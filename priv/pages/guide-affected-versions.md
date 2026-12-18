%{
  title: "Affected Versions",
  description: "What version facts a case records and how the published ranges are derived from them"
}
---

A case never stores version ranges. It stores **facts**: the commit that
introduced the vulnerability and the commit or commits that fixed it.
Everything version-shaped in the published record is derived from those
facts and the package's git repository. A release is affected exactly when
it contains an introducing commit and no fixing commit that descends from
it. A vulnerability fixed and later reintroduced is recorded with a second
introducing commit and yields a second range; one without a released fix
yields an open-ended one.

Because everything is derived from them, the facts must be right:

- **The introducing commit is verified, never trusted.** It is the commit
  that added the vulnerable code (its parent must not contain it), not one
  that merely touched the file, and neither the reporter nor the advisory
  is authoritative about it.
- **The fix is where the vulnerability actually closes.** A follow-up
  correcting an incomplete first patch is the real boundary, and a fix
  backported to several branches has several SHAs; list them all.
- **Full 40-character commit SHAs, never tag SHAs.**

## What the Record Shows

Each affected package lists its distribution channels, prefilled by the
`otp` / `elixir` / `gleam` presets, and the derivation speaks each
channel's vocabulary: semver for a Hex package, OTP release and
per-application versions for OTP, plain commit SHAs for the source
repository. The CPE applicability ranges come out of the same derivation.

Most channels state each affected span as a bounded range, `from X before Y`.
OTP releases do not, because the version scheme only partially orders them: a
maintenance release like `27.3.4.15` and a `28.0` each carry changes the other
lacks, so no range can span the two. An OTP package with fixes on several
maintenance lines is published instead as one entry open from the introducing
release, carrying a transition per fix. A reader's version picks up the fixes
on its own line and no others.

## Deriving

Derivation runs on its own a few seconds after a boundary fact, a channel,
or the package changes. Until it has run, the package is out of date, and a
stale or empty derivation renders as *no affected versions*. The case flags
stale packages and the **Publication** tab refuses to publish over them.
Press **Derive the case** to derive at once. It also fetches each repository
again, so tags pushed since the last fetch are seen. The automatic run does
not fetch.

If the derived ranges disagree with the advisory, a boundary commit is
wrong. Investigate before trusting either side.

## The Odd Cases

- **The fix is in no release yet.** The derivation reports it as pending and
  blocks publishing. Once the release is tagged, refresh the derivation to
  clear it; the cached result does not notice upstream changes on its own.
  When staying unreleased is intentional (a hotfix released from a
  maintenance branch and not merged back, leaving one of several fix commits
  outside every release), allow unreleased fixes on the package.
- **The repository is gone.** When a project deletes its repository or takes
  it private, derivation cannot place any commit and blocks publishing with
  *cannot resolve versions*. Tick *repository is no longer reachable* on the
  package and give every boundary a version as well as a commit. The ranges
  then derive from the versions you stated, the commits keep bounding the
  repository channel, and the record's commit links ship tagged `broken-link`
  so a reader knows they lead nowhere.
- **Vulnerable since the beginning of OTP's git history**: tick the OTP
  preset's since-creation checkbox. It stands for the erlang/otp root commit,
  and selects *unknown* for versions outside the derived ranges (below). When
  the flaw is older than the import too, give that boundary the version `0`:
  the range then starts at `0`, on the release channel and on the
  application's.
- **Unsure whether releases older than the introducing commit are safe?** Set
  the package's *versions outside the derived ranges* to **unknown** — for a
  repository whose history starts at a squashed import, or when nobody audited
  that far back. The record then claims nothing about them
  (`defaultStatus: unknown`) and instead lists the releases carrying the fix
  explicitly as unaffected, since "never contained the introducing commit" is
  the proof it just declined to make. The CPE range drops its lower bound,
  treating the older era as possibly affected. The default, **unaffected**, asserts
  every release outside the derived ranges is known safe. The OTP preset
  selects unknown for a root-commit intro; it is an ordinary setting from there
  on.
- **Everything is affected except what carries the fix?** Set the same setting
  to **affected**. The record then lists the releases carrying the fix and
  calls every other version vulnerable, which suits a product whose releases
  cannot be enumerated, or a flaw as old as the code. The CPE ranges cover the
  gaps between the fixed spans.
- **No usable repository**: it is gone, or its tags are unreliable or
  incomplete. Enter explicit version boundaries instead of commits.
- **One repository holds several packages** and tags each as
  `<package>-v<version>`: set the repository channel's version prefix to the
  package's own, e.g. `ueberauth_apple-v`. Only its tags then count.
- **Prereleases** count as releases unless the project opts out, as OTP
  does.
- **A hosted service** has no versions. When it is deployed from the
  package's repository, its channel is dated by the boundary commits. Date
  boundaries entered on the channel replace those dates and are published
  verbatim.
