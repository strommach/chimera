PREFIX ?= $(HOME)/.local
PORT ?= 8080

.PHONY: help ui cli desktop install install-skill serve mcp test check clean

help:
	@echo "Chimera build & install targets:"
	@echo "  make ui            Install frontend deps and build ui/dist"
	@echo "  make cli           Build release 'chimera' & 'chimera-cli' (includes Web UI & MCP)"
	@echo "  make desktop       Build native Tauri desktop bundle (.dmg / .AppImage / .msi)"
	@echo "  make install       Build and install 'chimera' & 'chimera-cli' to $(PREFIX)/bin"
	@echo "  make install-skill Install skills/chimera-re into ~/.gemini/antigravity/skills/"
	@echo "  make serve         Launch Web UI on http://127.0.0.1:$(PORT) (pass TARGET=<path>)"
	@echo "  make mcp           Launch stdio MCP server (pass TARGET=<path> optionally)"
	@echo "  make test          Run Rust workspace tests"

ui:
	pnpm --dir ui install --frozen-lockfile
	pnpm --dir ui build

cli: ui
	cargo build --release -p chimera-cli

desktop: ui
	cargo tauri build

install: cli
	@mkdir -p "$(PREFIX)/bin"
	install -m 755 target/release/chimera "$(PREFIX)/bin/chimera"
	install -m 755 target/release/chimera-cli "$(PREFIX)/bin/chimera-cli"
	@echo "Installed chimera and chimera-cli into $(PREFIX)/bin"

install-skill:
	@mkdir -p "$(HOME)/.gemini/antigravity/skills/chimera-re"
	cp -R skills/chimera-re/. "$(HOME)/.gemini/antigravity/skills/chimera-re/"
	@echo "Installed chimera-re skill into $(HOME)/.gemini/antigravity/skills/chimera-re"

serve:
	cargo run --release -p chimera-cli --bin chimera -- serve $(TARGET) --port $(PORT) --open

mcp:
	cargo run --release -p chimera-cli --bin chimera -- mcp $(TARGET)

test:
	cargo test --workspace --exclude chimera-py

check:
	cargo check --workspace
	pnpm --dir ui check

clean:
	cargo clean
	rm -rf ui/dist
