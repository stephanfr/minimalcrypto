# Copyright 2026 Stephan Friedl. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

include Makefile.toolchain.aarch64.mk

MINIMALCLIB_DIR ?= ../minimalclib
MINIMALSTDLIB_DIR ?= ../minimalstdlib

CPP_SRC_DIR := src

OBJ_DIR := build/aarch64
LIB_DIR := lib/aarch64

LIB := $(LIB_DIR)/libminimalcrypto.a
CPP_SRC := $(wildcard $(CPP_SRC_DIR)/*.cpp)
CPP_OBJ := $(CPP_SRC:$(CPP_SRC_DIR)/%.cpp=$(OBJ_DIR)/%.o)
CPP_DEP := $(CPP_OBJ:.o=.d)
DEPFLAGS := -MMD -MP

#  One library serves EL1, EL2 and EL3.  EL2 and EL3 don't save the kernel's FP/SIMD registers and have no libc, so it
#      may use neither, and nor may the compiler make a loop into a call to memcpy or memset.

CRYPTO_FLAGS := -O2 -mgeneral-regs-only -fno-builtin -fno-tree-loop-distribute-patterns

#  The one file that uses the FP/SIMD registers, which only sha256_engine::for_cpu() leads to.

HARDWARE_FLAGS := -O2 -mcpu=cortex-a53+sha2 -fno-builtin -fno-tree-loop-distribute-patterns

$(OBJ_DIR)/sha256_instructions.o: CRYPTO_FLAGS := $(HARDWARE_FLAGS)

INCLUDE_DIRS := -Iinclude -I$(MINIMALCLIB_DIR)/include -I$(MINIMALSTDLIB_DIR)/include $(INCLUDE_DIRS)

NM := $(OBJCOPY:objcopy=nm)
SIZE := $(OBJCOPY:objcopy=size)

.PHONY: lib check clean

lib: $(LIB) check

$(LIB): $(CPP_OBJ)
	@/bin/mkdir -p $(LIB_DIR)
	/bin/rm -f $(LIB)
	$(AR) rcs $(LIB) $(CPP_OBJ)

$(OBJ_DIR)/%.o: $(CPP_SRC_DIR)/%.cpp Makefile.aarch64.mk
	@/bin/mkdir -p $(OBJ_DIR)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(CRYPTO_FLAGS) $(DEPFLAGS) -fstack-usage -c $< -o $@

-include $(CPP_DEP)

#  Links what a caller of verify() and SHA-512 gets, as the boot code is, and the whole library.  Neither may need
#      anything else or have writable data, and neither anything for secrets nor FP/SIMD code may
#      come with the first.  software.elf is what a caller of SHA-256 without for_cpu() gets.

SECRET_SYMBOLS := key_pair|secret_scalar|multiply_base|x25519|random_generator|random_stream|chacha20|poly1305|hmac

check: $(LIB)
	@$(LD) -r $(OBJ_DIR)/ed25519_verify.o -L$(LIB_DIR) -lminimalcrypto -o $(OBJ_DIR)/boot.elf
	@$(LD) -r $(OBJ_DIR)/hmac_sha256.o -L$(LIB_DIR) -lminimalcrypto -o $(OBJ_DIR)/software.elf
	@$(LD) -r $(CPP_OBJ) -o $(OBJ_DIR)/all.elf
	@if $(NM) -u $(OBJ_DIR)/boot.elf $(OBJ_DIR)/all.elf | grep -E ' [Uw] '; then \
		echo "ERROR: the library needs something from outside it (above)"; exit 1; \
	fi
	@if $(SIZE) $(CPP_OBJ) | awk 'NR > 1 && $$2 + $$3 > 0 { print; bad = 1 } END { exit !bad }'; then \
		echo "ERROR: the library has writable data (above)"; exit 1; \
	fi
	@if $(NM) -C $(OBJ_DIR)/boot.elf | grep -E '$(SECRET_SYMBOLS)'; then \
		echo "ERROR: code for secrets comes along with verify() (above)"; exit 1; \
	fi
	@if $(NM) $(OBJ_DIR)/boot.elf $(OBJ_DIR)/software.elf | grep 'instruction'; then \
		echo "ERROR: FP/SIMD code comes along with verify(), or with SHA-256 in software (above)"; exit 1; \
	fi

#  Programs that test the library as built here: see target-trace in Makefile.test.mk.

.PHONY: target-programs

target-programs: $(OBJ_DIR)/known_answers.elf $(OBJ_DIR)/hardware_check.elf $(OBJ_DIR)/secret_trace.elf $(OBJ_DIR)/secret_leak.elf

$(OBJ_DIR)/secret_leak.elf: test/target/secret_trace.cpp $(LIB) $(wildcard test/target/*.h test/secrets/*.h)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(CRYPTO_FLAGS) -DLEAK_ON_PURPOSE -c $< -o $(@:.elf=.o)
	$(LD) $(@:.elf=.o) $(LIB) -o $@

$(OBJ_DIR)/known_answers.elf $(OBJ_DIR)/hardware_check.elf $(OBJ_DIR)/secret_trace.elf: $(OBJ_DIR)/%.elf: test/target/%.cpp $(LIB) $(wildcard test/target/*.h test/secrets/*.h)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(CRYPTO_FLAGS) -c $< -o $(@:.elf=.o)
	$(LD) $(@:.elf=.o) $(LIB) -o $@

clean:
	/bin/rm -rf $(LIB_DIR) $(OBJ_DIR)
