"""Generate a credential-free formula for a Homebrew tap."""
import argparse
import hashlib
from pathlib import Path
import re


def formula(version, digest):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid_version")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid_digest")
    return f'''class KdbxAi < Formula
  desc "Local KDBX vault and secure web logins"
  homepage "https://github.com/flora535/kdbx-ai"
  url "https://github.com/flora535/kdbx-ai/releases/download/v{version}/kdbx-ai-{version}-macos-arm64.tar.gz"
  sha256 "{digest}"
  version "{version}"
  depends_on macos: :ventura
  depends_on arch: :arm64

  def install
    libexec.install Dir["*"]
    # Keep Homebrew's metafile relocation from changing the verified payload.
    cp libexec/"README.md", prefix/"README.md"
    bin.install_symlink libexec/"kda"
    bin.install_symlink libexec/"kda" => "kdbx-ai"
  end

  def caveats
    <<~EOS
      Run kda to choose a vault and authorize background unlock.
      Administrator access is requested when activating the protected runtime.
    EOS
  end

  test do
    assert_match "kda {version}", shell_output("#{{bin}}/kda --version")
  end
end
'''


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.file_digest(args.archive.open("rb"), "sha256").hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(formula(args.version, digest))
