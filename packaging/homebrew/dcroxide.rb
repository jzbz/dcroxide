class Dcroxide < Formula
  desc "From-scratch Rust implementation of the Decred full-node daemon"
  homepage "https://github.com/jzbz/dcroxide"
  version "__VERSION__"
  license "ISC"

  livecheck do
    url :stable
    strategy :github_latest
  end

  depends_on :linux
  depends_on arch: :x86_64

  url "https://github.com/jzbz/dcroxide/releases/download/v__VERSION__/dcroxide-v__VERSION__-x86_64-unknown-linux-gnu.tar.gz"
  sha256 "__SHA256_LINUX_X86_64__"

  def install
    bin.install "dcroxide", "addblock", "promptsecret", "gencerts"
    doc.install "README.md", "SECURITY.md" if File.exist?("README.md")
  end

  test do
    assert_match "dcroxide", shell_output("#{bin}/dcroxide --version")
  end
end
