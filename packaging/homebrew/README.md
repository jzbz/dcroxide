# Homebrew

A Linux (`x86_64`) formula template for the shared tap (`github.com/jzbz/homebrew-tap`),
matching ADR-0014's Tier 1 binary target (`x86_64-unknown-linux-gnu`).

## The tap

Once the first release is published, `github.com/jzbz/homebrew-tap` will carry
`Formula/dcroxide.rb`:

    brew tap jzbz/tap
    brew install dcroxide

or in one step, without tapping first:

    brew install jzbz/tap/dcroxide

The formula installs the published Tier 1 `x86_64-unknown-linux-gnu` binaries
(`dcroxide`, `addblock`, `promptsecret`, `gencerts`).

## Two copies of the formula

`dcroxide.rb` here is the template, with `__VERSION__` and
`__SHA256_LINUX_X86_64__` placeholders. The tap's `Formula/dcroxide.rb` is that
template with a published release's version and verified hash filled in. Edit
the template, never the tap's copy: the next release overwrites the tap's copy
from the template.

## Per release

Only after the release is published and `SHA256SUMS.asc` is attached. From this
repository's root, with the tap checked out at `../../homebrew-tap`:

    ./packaging/homebrew/update-formula.sh v0.1.0 ../../homebrew-tap/Formula/dcroxide.rb

The script writes into a temporary file beside the target and moves it into
place only once every check has passed; a failure leaves the tap's copy
untouched.

It writes the file and stops. Stage the one file, check the diff, and sign the
commit by hand:

    git -C ../../homebrew-tap add Formula/dcroxide.rb
    git -C ../../homebrew-tap diff --staged

    cd ../../homebrew-tap && git commit -S -F - <<'EOF'
    dcroxide 0.1.0
    EOF

Verify the signed commit before pushing:

    git -C ../../homebrew-tap fetch origin
    git -C ../../homebrew-tap log --format='%h %G? %GF %s' HEAD --not --remotes
    git -C ../../homebrew-tap push origin master

## What the script checks

It downloads `SHA256SUMS` and `SHA256SUMS.asc` first and verifies the signature
from gpg's machine-readable status lines: exactly one signature, `GOODSIG`, no
bad/expired/revoked/unverifiable result, and `VALIDSIG` naming the release
key's full fingerprint. Only then does it download the release archive, hash
it, and require it to match its single line in the signed `SHA256SUMS`.

## The release key

The script needs gpg with the release key's public half already in its keyring;
it imports nothing and fetches no key. On another machine, import it once from
a keyserver:

    gpg --keyserver hkps://keys.openpgp.org --recv-keys 252B901C88853CF9F9392559249738C8641C3359

or from GitHub:

    curl -sL https://github.com/jzbz.gpg | gpg --import

and check that `gpg --fingerprint 252B901C88853CF9F9392559249738C8641C3359`
shows `252B 901C 8885 3CF9 F939  2559 2497 38C8 641C 3359`.
