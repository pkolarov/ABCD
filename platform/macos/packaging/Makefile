#!/usr/bin/make -f
# DDS Platform for macOS — Build & Package
#
# Usage:
#   make pkg                 # Build everything and produce .pkg
#   make rust-binaries       # Build dds-node + dds CLI
#   make dotnet-agent        # Publish self-contained DdsPolicyAgent
#   make verify-pkg          # Check a built .pkg: every program fits ARCH
#   make test                # Run the tests of the operator scripts
#   make clean               # Remove build artifacts
#
# Variables:
#   ARCH          — Target architecture (default: current machine)
#   VERSION       — Package version (default: 0.1.0)
#   BUILD_MODE    — release or debug (default: release)
#   SIGNING_IDENTITY — Apple Developer ID for productsign (optional)

SHELL := /bin/zsh
.DEFAULT_GOAL := pkg
export PATH := $(HOME)/.cargo/bin:/usr/local/bin:/opt/homebrew/bin:$(PATH)

# ---- Configuration ----
ARCH          ?= $(shell uname -m)
VERSION       ?= 0.1.0
BUILD_MODE    ?= release
REPO_ROOT     := $(shell cd ../../.. && pwd)
PKG_DIR       := $(CURDIR)
BUILD_DIR     := $(CURDIR)/build
PAYLOAD_DIR   := $(BUILD_DIR)/pkg-root
SCRIPTS_DIR   := $(CURDIR)/scripts
AGENT_PROJ    := $(REPO_ROOT)/platform/macos/DdsPolicyAgent/DdsPolicyAgent.MacOS.csproj

# Map architecture names
ifeq ($(ARCH),arm64)
  RUST_TARGET := aarch64-apple-darwin
  DOTNET_RID  := osx-arm64
  MAC_ARCH    := arm64
else ifeq ($(ARCH),aarch64)
  RUST_TARGET := aarch64-apple-darwin
  DOTNET_RID  := osx-arm64
  MAC_ARCH    := arm64
else ifeq ($(ARCH),x86_64)
  RUST_TARGET := x86_64-apple-darwin
  DOTNET_RID  := osx-x64
  MAC_ARCH    := x86_64
else
  # Anything else would build x86_64 programs under a wrong package name.
  $(error ARCH must be arm64 or x86_64, not "$(ARCH)")
endif

# Always with --target, also for this machine's own architecture. Without
# it cargo builds for the host whatever ARCH says, and the x86_64 package
# contained arm64 programs.
CARGO_FLAGS := --$(BUILD_MODE)
ifeq ($(BUILD_MODE),debug)
  CARGO_FLAGS :=
endif
CARGO_FLAGS += --target $(RUST_TARGET)
CARGO_OUT   := $(REPO_ROOT)/target/$(RUST_TARGET)/$(BUILD_MODE)

PKG_NAME := DDS-Platform-macOS-$(VERSION)-$(ARCH).pkg

# ---- Targets ----

.PHONY: pkg rust-binaries dotnet-agent pkg-payload component-pkg product-pkg verify-pkg sign test clean

pkg: product-pkg
	@echo ""
	@echo "=== Package built: $(BUILD_DIR)/$(PKG_NAME) ==="
	@echo ""

rust-binaries:
	@echo "[1/4] Building Rust binaries ($(BUILD_MODE), $(RUST_TARGET))..."
	cd "$(REPO_ROOT)" && cargo build $(CARGO_FLAGS) -p dds-node --features fido2 -p dds-cli -p dds-fido2-test -p dds-fido2-cli
	@echo "  dds-node:  $(CARGO_OUT)/dds-node"
	@echo "  dds:       $(CARGO_OUT)/dds"
	@echo "  dds-fido2: $(CARGO_OUT)/dds-fido2"

dotnet-agent:
	@echo "[2/4] Publishing .NET agent (self-contained, $(DOTNET_RID))..."
	dotnet publish "$(AGENT_PROJ)" \
		-c Release \
		-r "$(DOTNET_RID)" \
		--self-contained true \
		-p:PublishSingleFile=true \
		-p:PublishTrimmed=false \
		-p:UseAppHost=true \
		-o "$(BUILD_DIR)/agent"
	@echo "  Agent binary: $(BUILD_DIR)/agent/DdsPolicyAgent.MacOS"

pkg-payload: rust-binaries dotnet-agent
	@echo "[3/4] Assembling package payload..."
	rm -rf "$(PAYLOAD_DIR)"
	mkdir -p "$(PAYLOAD_DIR)/usr/local/bin"
	mkdir -p "$(PAYLOAD_DIR)/usr/local/sbin"
	mkdir -p "$(PAYLOAD_DIR)/usr/local/lib/dds"
	mkdir -p "$(PAYLOAD_DIR)/Library/LaunchDaemons"
	mkdir -p "$(PAYLOAD_DIR)/Library/Application Support/DDS"

	# Rust binaries
	cp "$(CARGO_OUT)/dds-node" "$(PAYLOAD_DIR)/usr/local/bin/"
	cp "$(CARGO_OUT)/dds" "$(PAYLOAD_DIR)/usr/local/bin/"
	cp "$(CARGO_OUT)/dds-fido2-test" "$(PAYLOAD_DIR)/usr/local/bin/"
	cp "$(CARGO_OUT)/dds-fido2" "$(PAYLOAD_DIR)/usr/local/bin/"

	# Bootstrap + admin scripts
	cp "$(PKG_DIR)/dds-bootstrap-domain.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-bootstrap-domain"
	cp "$(PKG_DIR)/dds-enroll-admin.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-enroll-admin"
	cp "$(PKG_DIR)/dds-admit-node.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-admit-node"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-bootstrap-domain"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-enroll-admin"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-admit-node"

	# Code shared by the scripts above and below
	cp "$(PKG_DIR)/dds-common.sh" "$(PAYLOAD_DIR)/usr/local/lib/dds/dds-common.sh"
	chmod 644 "$(PAYLOAD_DIR)/usr/local/lib/dds/dds-common.sh"

	# CRUD wizard entry points (domain/user/account) + uninstall
	cp "$(PKG_DIR)/dds-domain.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-domain"
	cp "$(PKG_DIR)/dds-user.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-user"
	cp "$(PKG_DIR)/dds-account.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-account"
	cp "$(PKG_DIR)/dds-uninstall.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-uninstall"
	cp "$(PKG_DIR)/dds-verify-replication.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-verify-replication"
	cp "$(PKG_DIR)/dds-status.sh" "$(PAYLOAD_DIR)/usr/local/bin/dds-status"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-domain"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-user"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-account"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-uninstall"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-verify-replication"
	chmod +x "$(PAYLOAD_DIR)/usr/local/bin/dds-status"

	# Sealed-passphrase helpers (System Keychain integration).
	# `dds-node provision` auto-detects /usr/local/sbin/dds-keychain-{seal,unseal}
	# and seals on first run when DDS_NODE_PASSPHRASE isn't already set.
	# `dds-launchd-wrapper` is the LaunchDaemon entrypoint that unseals at
	# every service start. See platform/macos/packaging/SEALED-PASSPHRASE.md.
	cp "$(PKG_DIR)/helpers/dds-keychain-seal.sh"   "$(PAYLOAD_DIR)/usr/local/sbin/dds-keychain-seal"
	cp "$(PKG_DIR)/helpers/dds-keychain-unseal.sh" "$(PAYLOAD_DIR)/usr/local/sbin/dds-keychain-unseal"
	cp "$(PKG_DIR)/helpers/dds-launchd-wrapper.sh" "$(PAYLOAD_DIR)/usr/local/sbin/dds-launchd-wrapper"
	cp "$(PKG_DIR)/helpers/dds-watchdog.sh"        "$(PAYLOAD_DIR)/usr/local/sbin/dds-watchdog"
	cp "$(PKG_DIR)/helpers/dds-policyagent-wrapper.sh" "$(PAYLOAD_DIR)/usr/local/sbin/dds-policyagent-wrapper"
	chmod +x "$(PAYLOAD_DIR)/usr/local/sbin/dds-keychain-seal"
	chmod +x "$(PAYLOAD_DIR)/usr/local/sbin/dds-keychain-unseal"
	chmod +x "$(PAYLOAD_DIR)/usr/local/sbin/dds-launchd-wrapper"
	chmod +x "$(PAYLOAD_DIR)/usr/local/sbin/dds-watchdog"
	chmod +x "$(PAYLOAD_DIR)/usr/local/sbin/dds-policyagent-wrapper"

	# .NET agent (self-contained single binary)
	cp "$(BUILD_DIR)/agent/DdsPolicyAgent.MacOS" "$(PAYLOAD_DIR)/usr/local/lib/dds/"
	cp "$(PKG_DIR)/appsettings.production.json" "$(PAYLOAD_DIR)/usr/local/lib/dds/appsettings.json"

	# LaunchDaemons (disabled by default)
	cp "$(PKG_DIR)/com.dds.node.plist" "$(PAYLOAD_DIR)/Library/LaunchDaemons/"
	cp "$(PKG_DIR)/com.dds.policyagent.plist" "$(PAYLOAD_DIR)/Library/LaunchDaemons/"
	cp "$(PKG_DIR)/com.dds.watchdog.plist" "$(PAYLOAD_DIR)/Library/LaunchDaemons/"

	# Config template
	cp "$(PKG_DIR)/dds.toml.template" "$(PAYLOAD_DIR)/Library/Application Support/DDS/"

	# Example policy-publish JSON (referenced by dds-account's usage text)
	mkdir -p "$(PAYLOAD_DIR)/usr/local/share/doc/dds/examples"
	cp "$(PKG_DIR)/examples/account-create.json" "$(PAYLOAD_DIR)/usr/local/share/doc/dds/examples/"

	@echo "  Payload assembled at $(PAYLOAD_DIR)"

component-pkg: pkg-payload
	@echo "[4/4] Building component .pkg..."
	mkdir -p "$(BUILD_DIR)"
	pkgbuild \
		--root "$(PAYLOAD_DIR)" \
		--identifier "com.dds.platform" \
		--version "$(VERSION)" \
		--scripts "$(SCRIPTS_DIR)" \
		--install-location "/" \
		"$(BUILD_DIR)/dds-platform-component.pkg"

product-pkg: component-pkg
	# The installer then refuses a package for the wrong kind of Mac.
	sed 's/hostArchitectures="[^"]*"/hostArchitectures="$(MAC_ARCH)"/' "$(PKG_DIR)/distribution.xml" > "$(BUILD_DIR)/distribution.xml"
	productbuild \
		--distribution "$(BUILD_DIR)/distribution.xml" \
		--package-path "$(BUILD_DIR)" \
		--version "$(VERSION)" \
		"$(BUILD_DIR)/$(PKG_NAME)"

verify-pkg:
	"$(PKG_DIR)/verify-pkg-arch.sh" "$(BUILD_DIR)/$(PKG_NAME)" "$(MAC_ARCH)"

test:
	"$(REPO_ROOT)/platform/macos/tests/wizards/run.zsh"

sign: product-pkg
ifdef SIGNING_IDENTITY
	productsign \
		--sign "$(SIGNING_IDENTITY)" \
		"$(BUILD_DIR)/$(PKG_NAME)" \
		"$(BUILD_DIR)/$(PKG_NAME:.pkg=-signed.pkg)"
	mv "$(BUILD_DIR)/$(PKG_NAME:.pkg=-signed.pkg)" "$(BUILD_DIR)/$(PKG_NAME)"
	@echo "  Signed: $(BUILD_DIR)/$(PKG_NAME)"
else
	@echo "  SIGNING_IDENTITY not set — skipping signature"
endif

clean:
	rm -rf "$(BUILD_DIR)"
	@echo "  Cleaned build directory"
