CURDIR := $(shell pwd)
BASEDIR := $(abspath $(CURDIR)/..)

PROJECT = katipo

ERTS_INCLUDE_DIR ?= $(shell erl -noshell -eval "io:format(\"~s/erts-~s/include/\", [code:root_dir(), erlang:system_info(version)]), halt().")
ERL_INTERFACE_INCLUDE_DIR ?= $(shell erl -noshell -eval "io:format(\"~s\", [code:lib_dir(erl_interface, include)]), halt().")
ERL_INTERFACE_LIB_DIR ?= $(shell erl -noshell -eval "io:format(\"~s\", [code:lib_dir(erl_interface, lib)]), halt().")

C_SRC_DIR = $(CURDIR)
C_SRC_OUTPUT ?= $(CURDIR)/../priv/$(PROJECT)

UNAME_SYS := $(shell uname -s)

# Support custom curl installation via CURL_PREFIX environment variable
# This is used in CI for HTTP/3 support
ifdef CURL_PREFIX
	CURL_CONFIG = $(CURL_PREFIX)/bin/curl-config
endif

ifeq ($(UNAME_SYS), Darwin)
	CC ?= cc
	# Prefer homebrew curl for HTTP/3 support if available
	ifndef CURL_CONFIG
		HOMEBREW_CURL := $(wildcard /opt/homebrew/opt/curl/bin/curl-config)
		ifneq ($(HOMEBREW_CURL),)
			CURL_CONFIG = /opt/homebrew/opt/curl/bin/curl-config
		else
			CURL_CONFIG = curl-config
		endif
	endif
	CFLAGS ?= -O3 -std=c99 -Wall -Wextra -Wmissing-prototypes $(shell pkg-config --cflags libevent)
	CXXFLAGS ?= -O3 -Wall
	LDFLAGS ?= -flat_namespace -undefined dynamic_lookup $(shell pkg-config --libs libevent)
else ifeq ($(UNAME_SYS), FreeBSD)
	CC ?= cc
	CURL_CONFIG ?= curl-config
	CFLAGS ?= -O3 -std=c99 -finline-functions -Wall -Wextra -Wmissing-prototypes -I /usr/local/include
	CXXFLAGS ?= -O3 -finline-functions -Wall
	LDLIBS += -L /usr/local/lib
else ifeq ($(UNAME_SYS), Linux)
	CC ?= gcc
	CURL_CONFIG ?= curl-config
	CFLAGS ?= -O3 -std=c99 -finline-functions -Wall -Wextra -Wmissing-prototypes
	CXXFLAGS ?= -O3 -finline-functions -Wall
	LDLIBS += -L /usr/local/lib
endif

CFLAGS += -fPIC -I $(ERTS_INCLUDE_DIR) -I $(ERL_INTERFACE_INCLUDE_DIR)
CXXFLAGS += -fPIC -I $(ERTS_INCLUDE_DIR) -I $(ERL_INTERFACE_INCLUDE_DIR)

# Coverage support: build with COVERAGE=1 to enable
ifdef COVERAGE
	CFLAGS += --coverage -O0 -g
	LDFLAGS += --coverage
endif

# AddressSanitizer support: build with SANITIZE=1 to detect memory leaks
ifdef SANITIZE
	CFLAGS += -fsanitize=address -fno-omit-frame-pointer -O1 -g
	LDFLAGS += -fsanitize=address
endif

# Hardening on Linux, where it otherwise depends on how the distribution
# built its compiler: Ubuntu's gcc turns most of this on by default,
# Debian's gcc and clang leave much of it out, and the port parses every
# response a server sends. The stack protector and, where the compiler has
# it, stack clash protection guard the stack; -pie lets ASLR move the port
# itself; -z relro and -z now make the GOT read-only once it has started.
#
# cc_accepts says whether $(CC) builds and links a trivial program with the
# given flags and no warning. It links rather than only preprocessing, as
# CC may carry linker flags (-Wl,..., -no-pie), which clang warns are
# unused when it does not link.
cc_accepts = $(shell printf 'int main(void) { return 0; }\n' | $(CC) $(1) -Werror -x c - -o /dev/null 2>/dev/null && echo y)
ifeq ($(UNAME_SYS), Linux)
	CFLAGS += -fstack-protector-strong
	ifneq ($(call cc_accepts,-fstack-clash-protection),)
		CFLAGS += -fstack-clash-protection
	endif
	LDFLAGS += -pie -Wl,-z,relro,-z,now
	# _FORTIFY_SOURCE only works when optimising (glibc warns otherwise,
	# and COVERAGE=1 builds with -O0) and gets in AddressSanitizer's way
	# (SANITIZE=1). CFLAGS' last -O is read from its unexpanded value:
	# expanding it here would run the erl lookups above on every make,
	# clean included. Level 3 needs gcc 12 or clang 9; glibc warns that an
	# older compiler gets level 2, so ask for that one there. -U first, as
	# the compiler may already define it with another level.
	ifneq ($(if $(SANITIZE),,$(filter-out -O0,$(lastword $(filter -O%,$(value CFLAGS))))),)
		FORTIFY_LEVEL := $(if $(call cc_accepts,-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -include stdio.h),3,2)
		CPPFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL)
	endif
endif

# Add curl include path from curl-config
CFLAGS += $(shell $(CURL_CONFIG) --cflags)

# Use CURL_CONFIG for curl libs
CURL_LIBS ?= $(shell $(CURL_CONFIG) --libs)
# On Darwin, -levent comes from pkg-config in LDFLAGS; on Linux/FreeBSD it's added below
LDLIBS += $(CURL_LIBS) -L $(ERL_INTERFACE_LIB_DIR) -lei
ifneq ($(UNAME_SYS), Darwin)
	LDLIBS += -levent
endif

# Detect curl features
CURL_VERSION := $(shell $(CURL_CONFIG) --version)
CURL_FEATURES := $(shell $(CURL_CONFIG) --features)
HAS_HTTP3 := $(findstring HTTP3,$(CURL_FEATURES))
HAS_HTTP2 := $(findstring HTTP2,$(CURL_FEATURES))

c_verbose_0 = @echo " C     " $(?F);
c_verbose = $(c_verbose_$(V))

cpp_verbose_0 = @echo " CPP   " $(?F);
cpp_verbose = $(cpp_verbose_$(V))

link_verbose_0 = @echo " LD    " $(@F);
link_verbose = $(link_verbose_$(V))

SOURCES := $(shell find $(C_SRC_DIR) -type f \( -name "*.c" -o -name "*.C" -o -name "*.cc" -o -name "*.cpp" \))
OBJECTS = $(addsuffix .o, $(basename $(SOURCES)))

COMPILE_C = $(c_verbose) $(CC) $(CFLAGS) $(CPPFLAGS) -c
COMPILE_CPP = $(cpp_verbose) $(CXX) $(CXXFLAGS) $(CPPFLAGS) -c

# Default target
.PHONY: all
all: $(C_SRC_OUTPUT)

# Print build info (can be called separately with 'make info')
.PHONY: info
info:
	@echo "======================================"
	@echo "Katipo Build Configuration"
	@echo "======================================"
	@echo "curl-config: $(CURL_CONFIG)"
	@echo "curl version: $(CURL_VERSION)"
	@echo "curl features: $(CURL_FEATURES)"
	@echo ""
ifeq ($(HAS_HTTP3),HTTP3)
	@echo "HTTP/3 support: ENABLED"
else
	@echo "HTTP/3 support: DISABLED (curl not built with HTTP/3)"
endif
ifeq ($(HAS_HTTP2),HTTP2)
	@echo "HTTP/2 support: ENABLED"
else
	@echo "HTTP/2 support: DISABLED"
endif
	@echo "======================================"
	@echo ""

# Print info on first compile (when .o files don't exist)
$(C_SRC_OUTPUT): $(OBJECTS)
	@if [ ! -f $@ ]; then \
		echo "======================================"; \
		echo "Katipo Build Configuration"; \
		echo "======================================"; \
		echo "curl-config: $(CURL_CONFIG)"; \
		echo "curl version: $(CURL_VERSION)"; \
		echo "curl features: $(CURL_FEATURES)"; \
		echo ""; \
		if echo "$(CURL_FEATURES)" | grep -q HTTP3; then \
			echo "HTTP/3 support: ENABLED"; \
		else \
			echo "HTTP/3 support: DISABLED (curl not built with HTTP/3)"; \
		fi; \
		if echo "$(CURL_FEATURES)" | grep -q HTTP2; then \
			echo "HTTP/2 support: ENABLED"; \
		else \
			echo "HTTP/2 support: DISABLED"; \
		fi; \
		echo "======================================"; \
		echo ""; \
	fi
	@mkdir -p $(BASEDIR)/priv/
	$(link_verbose) $(CC) $(OBJECTS) $(LDFLAGS) $(LDLIBS) -o $(C_SRC_OUTPUT)

%.o: %.c
	$(COMPILE_C) $(OUTPUT_OPTION) $<

%.o: %.cc
	$(COMPILE_CPP) $(OUTPUT_OPTION) $<

%.o: %.C
	$(COMPILE_CPP) $(OUTPUT_OPTION) $<

%.o: %.cpp
	$(COMPILE_CPP) $(OUTPUT_OPTION) $<

clean:
	@rm -f $(C_SRC_OUTPUT) $(OBJECTS)

# Coverage targets
.PHONY: coverage-html coverage-clean

coverage-html:
	@if ls *.gcda 1>/dev/null 2>&1; then \
		lcov --capture --directory . --output-file coverage.info; \
		genhtml coverage.info --output-directory $(BASEDIR)/_build/cover/c_src; \
		rm -f coverage.info; \
		echo "C coverage report: $(BASEDIR)/_build/cover/c_src/index.html"; \
	else \
		echo "No coverage data found. Run tests first with COVERAGE=1 build."; \
	fi

coverage-clean:
	@rm -f *.gcda *.gcno *.gcov coverage.info
