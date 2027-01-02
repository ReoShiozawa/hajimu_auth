PYTHON ?= python3
ifeq ($(shell uname -s),Darwin)
BREW_PREFIX ?= $(shell brew --prefix)
SODIUM ?= $(BREW_PREFIX)/opt/libsodium
OPENSSL ?= $(BREW_PREFIX)/opt/openssl@3
endif
ifdef SODIUM
CPPFLAGS += -I$(SODIUM)/include
LDFLAGS += -L$(SODIUM)/lib
endif
ifdef OPENSSL
CPPFLAGS += -I$(OPENSSL)/include
LDFLAGS += -L$(OPENSSL)/lib
endif
LDLIBS += -lsodium -lcurl -lcrypto
ifneq (,$(filter Windows_NT UCRT64,$(OS) $(MSYSTEM)))
CPPFLAGS += -DWIN32_LEAN_AND_MEAN
else
PIC := -fPIC
endif
HAJIMU ?= ../../../jp/nihongo
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17
TARGET := hajimu_auth.hjp
.PHONY: all test
all: $(TARGET)
$(TARGET): plugin.cpp $(wildcard *.hpp *.h) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -I. $(PIC) -shared plugin.cpp $(LDFLAGS) $(LDLIBS) -o $@
test: all
	$(PYTHON) tests/regression.py "$(HAJIMU)"
	$(PYTHON) tests/offline_principal.py "$(HAJIMU)"
