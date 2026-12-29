BREW_PREFIX ?= $(shell brew --prefix)
SODIUM ?= $(BREW_PREFIX)/opt/libsodium
CPPFLAGS += -I$(SODIUM)/include
LDLIBS += -L$(SODIUM)/lib -lsodium
OPENSSL ?= $(BREW_PREFIX)/opt/openssl@3
CPPFLAGS += -I$(OPENSSL)/include
LDLIBS += -L$(OPENSSL)/lib -lcrypto -lcurl
HAJIMU ?= ../../../jp/nihongo
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17
TARGET := hajimu_auth.hjp
.PHONY: all test
all: $(TARGET)
$(TARGET): plugin.cpp $(wildcard *.hpp *.h) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -I. -fPIC -shared plugin.cpp $(LDLIBS) -o $@
test: all
	python3 tests/regression.py "$(HAJIMU)"
