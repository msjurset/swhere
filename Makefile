BINARY       := swhere
INSTALL_DIR  := $(HOME)/.local/bin
MAN_DIR      := $(HOME)/.local/share/man/man1
GO_BIN_DIR   := $(HOME)/workspace/go/bin
ZSH_COMP_DIR := $(HOME)/.oh-my-zsh/custom/completions
LDFLAGS      := -s -w

.PHONY: all build test vet clean install deploy completions

all: vet test build

build:
	go build -ldflags="$(LDFLAGS)" -o $(BINARY) .

test:
	go test -v -race ./...

vet:
	go vet ./...

install: completions
	@mkdir -p $(INSTALL_DIR) $(MAN_DIR)
	cp $(BINARY) $(INSTALL_DIR)/$(BINARY)
	cp $(BINARY).1 $(MAN_DIR)/$(BINARY).1
	@if [ -d "$(GO_BIN_DIR)" ]; then cp $(BINARY) $(GO_BIN_DIR)/$(BINARY); fi
	@if [ -d "$(ZSH_COMP_DIR)" ]; then cp completions/_$(BINARY) $(ZSH_COMP_DIR)/_$(BINARY); fi
	@echo "Installed $(BINARY) to $(INSTALL_DIR)/$(BINARY) and man page to $(MAN_DIR)/$(BINARY).1"

deploy: install

completions: build
	@mkdir -p completions
	./$(BINARY) -completion zsh > completions/_$(BINARY)
	./$(BINARY) -completion bash > completions/$(BINARY).bash

clean:
	rm -f $(BINARY)
