# Homebrew Formula template for Chimera (CLI + Web UI + MCP server).
# Publish in a tap repo as Formula/chimera.rb and update url/sha256 on release.

class Chimera < Formula
  desc "Fast, Rust-powered reverse engineering suite (CLI, embedded Web UI, and MCP server)"
  homepage "https://github.com/your-username/chimera"
  url "https://github.com/your-username/chimera/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"

  depends_on "node" => :build
  depends_on "pnpm" => :build
  depends_on "rust" => :build

  def install
    cd "ui" do
      system "pnpm", "install", "--frozen-lockfile"
      system "pnpm", "build"
    end

    system "cargo", "install", *std_cargo_args(path: "crates/chimera-cli")
    pkgshare.install "plugins"
    pkgshare.install "skills"
  end

  test do
    assert_match "chimera", shell_output("#{bin}/chimera --help")
  end
end
