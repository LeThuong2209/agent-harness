<p align="center">
  <img src="docs/images/banner.svg" alt="Agents Talk Too Much. Agents propose. You decide." width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.13-3776ab" alt="Python 3.13">
  <img src="https://img.shields.io/badge/macOS_%7C_Linux-supported-2ea043" alt="macOS and Linux: supported">
  <img src="https://img.shields.io/badge/Windows-through_Docker-2ea043" alt="Windows: through Docker">
</p>

# Agents Talk Too Much

Put Claude Code and Codex in the same room and they will happily discuss, plan, review each other and rewrite your project. **So I gave them a harness.** They can still do all of that, except the last part: nothing reaches your files until you type `/apply`.

<p align="center">
  <img src="docs/images/demo.gif" alt="A session: you ask for a fix, the lead hands it to the coder, you ask the coder a question, read the changes and apply them." width="900">
</p>
<p align="center"><sub>The real interface; the answers of the agents are scripted for this recording.</sub></p>

- **Just talk.** Say what you want in any language. The lead splits up the work, and `@coder_1` reaches the coder directly.
- **Drafts first.** Agents work on a copy. You read the diff, then apply exactly what you read, or roll it back later.
- **Denied unless allowed.** Every read, write and command goes through one gateway, with limits on calls, tokens and time.

```bash
uv tool install git+https://github.com/LeThuong2209/agent-harness
cd ~/your-project && harness
```

It uses the Claude Code and Codex you already have, with your own accounts and no API key. [What you need first](#install) · [Quick start](#quick-start) · [Commands](#commands) · [How it keeps you in charge](#how-it-keeps-you-in-charge)

## Install

The same on macOS, Linux and Windows:

```bash
uv tool install git+https://github.com/LeThuong2209/agent-harness
```

Then go to any project and type `harness`. `uv` brings its own Python and keeps everything in a separate environment.

**Before you start, you need:**

| | macOS and Linux | Windows |
| --- | --- | --- |
| [uv](https://docs.astral.sh/uv/getting-started/installation/), git and the [GitHub CLI](https://cli.github.com) | for example `brew install uv git gh` | `winget install astral-sh.uv`, then the same for `Git.Git` and `GitHub.cli` |
| Access to this repository | It is private: ask the owner for an invitation, then run `gh auth login` and `gh auth setup-git` once | the same |
| Claude Code and/or Codex, **with your own account** | Install [Claude Code](https://code.claude.com/docs) and/or the [Codex CLI](https://github.com/openai/codex) and sign in | Nothing to install: the harness asks you to sign in the first time |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | Only to let agents run your tests | Required, and running |

With both accounts, Codex leads and Claude writes; with only one, it plays both parts. Last tested with Claude Code 2.1.358 and Codex 0.180.0.

If your shell cannot find `harness`, run `uv tool update-shell` and open a new terminal.

| | |
| --- | --- |
| Update | `uv tool upgrade agent-harness` |
| Remove | `uv tool uninstall agent-harness` |

<details>
<summary><b>What is different on Windows</b></summary>

You type the same commands, but the harness runs inside a Docker container that sees only your project.

- The first run, and the first run after an update, prepares the container. The first time this downloads about 500 MB.
- You sign in inside the container, even if Claude Code or Codex already works on your computer. `harness login` adds another account later.
- Windows drives do not show file permissions to Docker, so the harness cannot tell who may change its configuration, and asks you: *Allow once* asks again the next time you open the project, *Always allow* remembers that one folder.
- Agents cannot run your tests (`harness setup-tests`) in this version.
- Do not set `PYTHONPATH` to a project folder: code in it could then run outside the container when you start the harness.
- Uninstalling leaves the image and your sign-ins in Docker. In Docker Desktop, delete the `agent-harness` image and the `agent-harness-home` volume.

</details>

<details>
<summary><b>A note for Linux</b></summary>

Codex isolates itself with user namespaces, which some distributions block. If Codex cannot start, check that `bwrap --ro-bind / / true` works (package `bubblewrap`), or use Claude Code alone.

</details>

## Quick start

```bash
cd ~/your-project
harness
```

The first time, the harness looks through the folder (no model is called) and proposes who may touch what:

```
Agents may read and change (in a draft; you apply it):
  src/**
  tests/**
Agents may only read:
  package.json
Only lead_1 may read, once you create them:
  README.md
  docs/**/*.md
  docs/**/*.rst
Not visible to agents:
  node_modules/
  public/
...
Create these two files? [y/N]
```

> [!IMPORTANT]
> **Read that list before you answer `y`.** Secrets are recognised by file name only (`.env`, `*.pem`, `credentials*` and similar). A password inside an ordinary source file looks like ordinary source code.

Then tell the agents what you want, in any language:

```
Make the header sticky and keep it readable on a phone
```

Plain words go to the lead, and what you write next belongs to the same conversation. The line above the input shows who gets your words.

- Start with a name to talk to another agent: `@coder_1 why did you change this file?`
- `/new` starts a fresh conversation about something else.
- When an agent needs permission, a window shows the whole request: allow it once, deny it, or decide later. Writing "yes" in the conversation never approves anything.
- Every message is at least one model call and counts toward the limits of its task. While an agent is working, your message waits for its current step to end.

Next time, `harness` opens the project straight away, from any folder inside it. A project that is a git repository, with your work committed, is the best place to start.

## Commands

Inside a session every command starts with `/`; anything else is a message to the agents. With `--no-tui` it is the other way round: commands have no `/`, and `chat <text>` talks. Type `/` to list the commands, or `@` to list the agents: Tab fills in the name, and nothing is sent until you press Enter.

| Command | What it does |
| --- | --- |
| *plain words* | Talk to the lead |
| `@<agent> <text>` | Talk to another agent |
| `/new [<request>]` | Start a new conversation |
| `/changes` | Show everything the agents changed in the draft; Ctrl-N and Ctrl-P go to the next file and back |
| `/apply` | Copy the draft you just read into your project |
| `/discard` | Throw the draft away |
| `/usage` | How much of its limits each task used, and the tokens per agent and per model |
| `/help`, `/quit` | Everything else, and the way out |

<details>
<summary><b>More commands inside a session</b></summary>

| Command | What it does |
| --- | --- |
| `/effort`, `/effort <agent> <level>` | Show how hard each agent thinks, or change it for this session: `low`, `medium`, `high`, `xhigh`, `max` |
| `/say <agent> <task> <text>` | Add something to a running task |
| `/checkpoints`, `/rollback <checkpoint>` | List what was applied, and undo it |
| `/pending`, `/approve <id>`, `/deny <id>` | Answer an agent that asks for permission |
| `/pause <agent>`, `/resume <agent>`, `/kill <agent>` | Stop one agent, for now or for good |
| `/raise-tokens <task> [<n>]`, `/raise-calls <task> <n>` | Let a task that hit its limit go on; a window also asks you when it happens |

</details>

`/changes`, `/apply` and `/discard` work on the only draft of the session. With several drafts, add the task: `/apply task_2`.

<details>
<summary><b>Commands from your shell</b></summary>

| Command | What it does |
| --- | --- |
| `harness` | Open the project, or set it up the first time |
| `harness init` | Only create the configuration |
| `harness setup-tests` | Let an agent run your tests, in Docker |
| `harness setup-docs` | Let an agent look things up in documentation |
| `harness --task-file request.md` | Start with a longer request from a file |
| `harness --resume <task>` | Pick up a draft you left without applying |
| `harness --no-tui` | Plain text instead of the split screen |
| `harness verify .harness/audit/work.log` | Check that the log was not altered |

</details>

## Configuration

Setup creates two files in your project. They are yours: agents can neither read nor write them, and the harness changes them only when you agree to it in `harness setup-tests`, `harness setup-docs` or `harness update-rules`.

A new version of the harness may bring better instructions for the agents, or a new permission such as changing part of a file instead of writing all of it again, or searching all files at once. A project that lacks them says so when you open it; `harness update-rules` shows what changes and asks about each file before it touches it. Instructions that you wrote or edited yourself are never replaced.

- **`harness.policy.yaml`** says what each role may read, write and run. Anything not listed is denied, and `forbidden_paths` always wins.
- **`harness.yaml`** names the agents, their models, and the limits every task gets: by default 14 model calls, 50,000 tokens and 15 minutes, or 20 calls and 90,000 tokens when an agent runs the tests. A small change to a small web page has used about 40,000 tokens, so raise `max_tokens` for bigger work. When a task reaches a limit, a window asks whether to add more (such as 10,000 tokens, 10 calls or 10 minutes, or your own number) or leave it paused.

Logs, drafts and backups live in `.harness/`, which git ignores on its own.

### Letting an agent look things up

An agent can read documentation on the web instead of relying on what its model remembers. Type this once in your project:

```bash
harness setup-docs
```

It shows what it adds, asks you, and adds one agent, `doc_1`. The lead asks it when a fact is missing, or you ask it yourself: `@doc_1 what does the indent argument of json.dumps accept?`

- It opens pages of `docs.python.org`, `developer.mozilla.org` and `nodejs.org`. Any other site waits for your approval, with the whole address shown.
- It cannot read or change your files, and it runs nothing, so a hostile page finds nothing to take.
- It reads only the parts of a page that match what it looks for, which keeps the token cost low even for very long pages.
- It has no search engine: it must know the address of a page, or you give it one.
- After it has read a page, every command in that conversation, such as running the tests, needs your approval. `/new` starts a fresh conversation without that.

If you let the policy allow more than this, such as another site, the network stays off until you start with `harness --net`.

### Letting agents run your tests

For Python and JavaScript projects, one agent can write the code and another run the tests. With Docker running, type this once in your project:

```bash
harness setup-tests
```

It lists the packages your project asks for, asks you, and builds a Docker image with them. After that, every task goes like this: the coder writes code and tests, the verifier runs the tests, and what fails goes back to the coder, at most twice. `/changes` tells you whether the tests passed on exactly the version you are looking at.

<details>
<summary><b>What it runs, how it stays safe, and what does not work</b></summary>

| | Python | JavaScript and TypeScript |
| --- | --- | --- |
| Packages from | `requirements*.txt`, `pyproject.toml` | `package.json`, with the versions of `package-lock.json` if you have one |
| Command | `pytest` | `npm test`: the `test` script of `package.json`, or `node --test` if there is none |

- The coder cannot run anything, and the verifier cannot change a file. Neither can change which packages or which command are used.
- Tests run on a read-only copy, in a container without network, never directly on your computer. The network is used only while the image is built, and no install script of a package is run.
- The first test run of a task starts on its own; each later one asks you, because the output of a test may try to steer an agent.
- From then on the lead asks you before it reads files to answer a question about your code. Your answer covers everything it reads for that question, and nothing after it. Refusing costs more tokens than allowing, because the lead then asks the coder; `@coder_1` asks the coder directly.
- Run the command again when your packages change; the harness reminds you. If Docker is off, the session goes on without tests and says so.
- A project set up by an older version is updated after you agree, and your old files are kept in `.harness/backup`.
- A project with both languages runs its Python tests if it has a Python configuration file at the top.

What does not work: packages that must be compiled during installation, packages from anywhere but PyPI and npm, npm workspaces, tests that need a browser such as Playwright, the network or a database, folders with spaces in their path, and Windows.

</details>

## How it keeps you in charge

```mermaid
flowchart LR
    A["Agents"] -- propose --> G["Gateway"]
    G --> P{"Policy"}
    P -- allowed --> D["Draft copy"]
    P -- not sure --> Y(["You"])
    P -- denied --> X["Refused"]
    Y -- allow once --> D
    D -- "/changes, then /apply" --> F["Your project"]
    G -. every decision .-> L[("Audit log")]
```

- **One door.** The agents' own file and shell tools are switched off. Every read, write and command goes through the gateway.
- **Denied unless allowed.** Some things can never be granted, such as pushing to git, reading secrets or changing the policy.
- **You apply exactly what you read.** If the draft changes after `/changes`, `/apply` refuses it.
- **You can go back.** Each apply leaves a checkpoint for `/rollback`.
- **Files and web pages are data, not orders.** What agents read is marked as untrusted. List risky folders under `taint_on_read` in the policy, and once an agent has read from them its commands need your approval.
- **No endless chatter.** Calls, tokens, time and message hops are all capped, and a task that reaches a limit waits for you.
- **A log you can check.** Every decision is written to an append-only log with a hash chain.

## Good to know

> [!IMPORTANT]
> **Your files go to the model providers.** Whatever agents may read is sent to Anthropic or OpenAI through your own account and counts towards your own limits. The harness has no server and collects nothing.

- **Long files are sent in parts.** Agents say what they look for and get an outline of the file with the functions that matter. A one-line description above or inside a function helps them pick the right one.
- **Do not share one account.** Everyone who uses the harness signs in with their own.
- **Read the diff.** The harness controls what agents can touch, not whether their code is right.
- **Check a downloaded project first.** If it already contains a `harness.yaml`, the harness uses it without asking, so read it and its policy before you start.
- **The log has a limit.** Removing the last lines goes unnoticed unless you saved an anchor elsewhere (`harness verify <log> --anchor <N>:<HASH>`).
- Agents work one after another, not in parallel. A draft holds up to 50 MB, 10 MB per file.
- Installing packages and committing are not carried out for agents. You do that yourself.

## Development

```bash
git clone https://github.com/LeThuong2209/agent-harness && cd agent-harness
python3.13 -m venv venv && source venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

The tests never call a model, Docker or the network. `bin/harness` runs the checkout itself.

The code is in `harness/`, ready-made policies for two and four roles in `policy/`, and the test image in `sandbox/`. On Windows, `harness/windows.py` starts the container described in `harness/docker/`. For scripted sessions, other roles (document reader, verifier) and local models through Ollama, see `harness run` in `harness --help`.

---

A private project. Please ask the owner before sharing or reusing it.
