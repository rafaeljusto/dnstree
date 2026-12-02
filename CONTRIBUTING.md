# Contribute to dnstree

- [Introduction](#introduction)
- [FAQ](#faq)
- [How can I contribute?](#how-can-i-contribute)
- [Communication](#communication)
- [Contribute code](#contribute-code)
  - [Commit subjects decide the version](#commit-subjects-decide-the-version)
  - [Testing](#testing)
  - [Demos](#demos)
  - [Working with forks](#working-with-forks)
- [Disclosing vulnerabilities](#disclosing-vulnerabilities)
- [Code style](#code-style)
- [Conduct](#conduct)

## Introduction

_Please note_: We take security and our users' trust very seriously. If you
believe you have found a security issue in dnstree, please disclose it by
contacting us at cadastros@rafael.net.br.

There are many ways in which you can contribute. The goal of this document is to
provide a high-level overview of how you can get involved in dnstree.

If you are unsure, ask, or open the issue or pull request anyway: the worst that
can happen is a polite request to change something.

That said, if you want to ensure that a pull request is likely to be merged,
talk to us! You can find out our thoughts and ensure that your contribution
won't clash with dnstree's direction. A great way to do this is via
[dnstree Discussions](https://github.com/rafaeljusto/dnstree/discussions).

## FAQ

- I am new to the community. Where can I find the
  [dnstree Code of Conduct?](https://github.com/rafaeljusto/dnstree/blob/main/CODE_OF_CONDUCT.md)

- I have a question. Where can I get
  [answers to questions regarding dnstree?](#communication)

- I would like to contribute but I am not sure how. Are there
  [easy ways to contribute?](#how-can-i-contribute)
  [Or good first issues?](https://github.com/rafaeljusto/dnstree/labels/good%20first%20issue)

- I want to talk to other dnstree users.
  [How can I become a part of the community?](#communication)

## How can I contribute?

If you want to start to contribute code right away, take a look at the
[list of good first issues](https://github.com/rafaeljusto/dnstree/labels/good%20first%20issue).

There are many other ways you can contribute. Here are a few things you can do
to help out:

- **Give us a star.** It may not seem like much, but it really makes a
  difference. This is something that everyone can do to help out dnstree.
  GitHub stars help the project gain visibility and stand out.

- **Report what you found in the wild.** dnstree exists to make broken
  delegations visible. If it drew something you did not expect, or stayed quiet
  about something it should have caught, that is worth an issue — paste the
  walk it drew.

- **Answer discussions.** If you think you know an answer or can provide some
  information that might help, please share it.

- **Help with open issues.** Some of them may lack necessary information, some
  are duplicates of older issues. You can help out by guiding people through
  the process of filling out the issue template, asking for clarifying
  information or pointing them to existing issues that match their description
  of the problem.

- **Review documentation changes.** Most documentation needs only a review for
  proper spelling and grammar. If you think a document can be improved in any
  way, feel free to hit the `edit` button at the top of the page.

- **Help with tests.** Pull requests may lack proper tests or test plans. These
  are needed for the change to be implemented safely.

## Communication

Check out [dnstree Discussions](https://github.com/rafaeljusto/dnstree/discussions).
This is a great place for in-depth discussions and lots of code examples, logs
and similar data.

## Contribute code

Unless you are fixing a known bug, we **strongly** recommend discussing it with
the maintainers via a GitHub issue before getting started, to ensure your work
is consistent with dnstree's direction and architecture.

All contributions are made via pull requests. To make a pull request, you will
need a GitHub account; if you are unclear on this process, see GitHub's
documentation on [forking](https://help.github.com/articles/fork-a-repo) and
[pull requests](https://help.github.com/articles/using-pull-requests). Pull
requests should be targeted at the `main` branch. Before creating a pull
request, go through this checklist:

1. Create a feature branch off of `main` so that changes do not get mixed up.
2. [Rebase](http://git-scm.com/book/en/Git-Branching-Rebasing) your local
   changes against the `main` branch.
3. Run `make check`. It builds, lints, runs the whole suite under `-race` and
   the pages' tests under node 22 or later, and checks the dependencies for
   known vulnerabilities — what CI runs, less hadolint, shellcheck, the
   packaging dry run with its installs, and the image builds.
4. Give the pull request title a descriptive prefix. See below: the pull
   request lands as one squashed commit under that title, and the release
   version is worked out from it.

If a pull request is not ready to be reviewed yet
[it should be marked as a "Draft"](https://docs.github.com/en/github/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/changing-the-stage-of-a-pull-request).

When pull requests fail the automated testing stages, authors are expected to
update their pull requests to address the failures until the tests pass.

Pull requests eligible for review

1. follow the repository's code formatting conventions;
2. include tests that prove that the change works as intended and does not add
   regressions;
3. document the changes in the code and/or the project's documentation;
4. pass the CI pipeline;
5. carry a title with one of the prefixes in the table below, since it becomes
   the commit subject on `main`.

Some other important notes when contributing:

- **Keep the dependency list short.** dnstree has three dependencies:
  `codeberg.org/miekg/dns`, because the standard library has no DNS wire-format
  codec, `golang.org/x/sys`, for the terminal size, and `golang.org/x/net`, for
  names typed in any script (`idna`), which the codec leaves to its callers.
  Everything else is standard library, and a pull request adding a dependency
  needs to argue for it.
- **Only three packages may import the DNS codec**: `transport`, `resolver` and
  `dnssec`, plus the fake nameserver that has to speak the wire format. The
  trace model, the renderers and the ASN lookups work on plain Go types, which
  is what keeps them testable without a network.
- **The tool always terminates and always draws what it learned.** Anything that
  follows a delegation needs a budget, and a hostile or broken zone must not be
  able to spend more than it.

### Commit subjects decide the version

Releases are cut by a workflow that reads the commits since the last tag and
works out the version their prefixes ask for. A subject with no known prefix
counts as a patch and is reported as unclassified, which means a feature under a
plain subject ships under a patch tag.

| Subject | Bump |
| --- | --- |
| `feat:`, `feature:` | minor |
| `fix:`, `docs:`, `refactor:`, `perf:`, `test:`, `build:`, `ci:`, `chore:`, `style:`, `revert:` | patch |
| any prefix with `!` (`feat!:`), or a `BREAKING CHANGE:` footer | major |

Pull requests are always squash merged, so their title is the subject that
lands on `main`. It is checked against the same table whenever the pull request
is opened or edited, and the commits on the branch are free to say whatever
helped while the work was in progress. You can check a title yourself:

```bash
go run ./cmd/next-version -check-title="feat: Draw a trace as a tree"
```

See [cmd/next-version](cmd/next-version/) for the details.

### Testing

The engine is tested offline against in-process authoritative servers
(`internal/testutil/fakens`), signed hierarchies included. If you are fixing the
way a delegation is followed, the fix belongs with a scenario that reproduces it
on purpose — there is a knob for lame servers, truncation, out-of-bailiwick
glue, broken signatures and more.

```bash
make check        # what CI runs, less hadolint, shellcheck, the packaging and the images
make lint         # go vet and golangci-lint
make js           # the pages' own logic, under node's built-in test runner (node 22 or later)
make lint-docker  # hadolint against the Dockerfile
make lint-sh      # shellcheck against the install script and scripts/
make vuln         # govulncheck against the vulnerability database
make goldens      # rewrite the renderer goldens and docs/trace.schema.json; read the diff
make live         # goes out to the real root servers; never part of check
make fuzz         # search with every fuzz test for FUZZTIME (30s) each, or those in FUZZPKG; check replays what they found
make demos        # re-record the terminal demos in docs/ from tapes/, and the 3d still
make demo-3d      # take only the still of --format web-3d in docs/
make roothints    # refresh the embedded root hints and trust anchors
make man          # render the man page from the usage text into build/; CI fails a usage it cannot read
make dist         # cross compile a release into dist/
make image        # build the container image for this machine
make image-web    # build the dnstree-web image for this machine
make web-lambda   # zip dnstree-web for AWS Lambda into build/
```

After touching anything concurrent or `fakens`, run
`go test -race -count=2 ./...`: races here have only shown up on the second
run. Tests that need the internet go behind `//go:build live`. A parser or
escaper of what a zone wrote comes with a fuzz test, and an input `make fuzz`
finds stays under `testdata/fuzz` with the fix. A new flag goes
in the usage string in `internal/cli/cli.go`, the README flag table,
`docs/index.html` and the tests; a flag that needs more than a row gets a
section in [`docs/guide/`](docs/guide/), linked from the row, and one that
answers a question users bring to a model a row in
[the plugin skill](packaging/plugin/skills/dnstree/SKILL.md).

### Demos

The recordings under `docs/` are written by [vhs](https://github.com/charmbracelet/vhs)
from the tapes in [tapes/](tapes/), one per scene. `make demos` rebuilds the
binary and records all four; it needs `ttyd` and `ffmpeg` on the PATH, and it
walks the real root servers, so the timings in a recording are whatever the
link gave that day. It then takes the still of `--format web-3d` with
[scripts/demo-3d.sh](scripts/demo-3d.sh), which serves a fresh walk and has
headless Chrome draw it without a GPU; `CHROME` names the browser when the
script cannot find it. `make check` leaves them alone.

The film of `--format web-3d` on the page, `docs/demo-3d.mp4`, is taken by
hand, since it needs a real GPU to run smoothly: serve a walk of
`www.example.com`, press `c`, and bring the download to the page's size and
shape, the same as the still's:

```bash
ffmpeg -i dnstree-www.example.com-A.webm \
  -vf "crop='min(iw,ih*12/7)':'min(ih,iw*7/12)',scale=1200:700:flags=lanczos,fps=30" \
  -c:v libx264 -crf 24 -preset slow -pix_fmt yuv420p -movflags +faststart -an \
  docs/demo-3d.mp4
```

### Working with forks

```bash
# First you clone the original repository
git clone git@github.com:rafaeljusto/dnstree.git
cd dnstree

# Next you add a git remote that is your fork:
git remote add fork git@github.com:<YOUR-GITHUB-USERNAME-HERE>/dnstree.git

# Next you fetch the latest changes from origin for main:
git fetch origin
git checkout main
git pull --rebase

# Next you create a new feature branch off of main:
git checkout -b my-feature-branch

# Now you do your work and commit your changes:
git add -A
git commit -a -m "fix: Say what the change does" -m "This is the body line. Closes #123"


# And the last step is pushing this to your fork
git push -u fork my-feature-branch
```

Now go to the project's GitHub Pull Request page and click "New pull request"

## Disclosing vulnerabilities

Please disclose vulnerabilities exclusively to
[cadastros@rafael.net.br](mailto:cadastros@rafael.net.br). Do not use GitHub
issues. See the [security policy](SECURITY.md).

## Code style

Run `make lint`. It runs `go vet` and golangci-lint, which covers the
formatting as well.

## Conduct

Whether you are a regular contributor or a newcomer, we care about making this
community a safe place for you and we've got your back.

[dnstree Community Code of Conduct](https://github.com/rafaeljusto/dnstree/blob/main/CODE_OF_CONDUCT.md)

We welcome discussion about creating a welcoming, safe, and productive
environment for the community. If you have any questions, feedback, or concerns
[please let us know](#communication).
