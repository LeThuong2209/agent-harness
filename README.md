# Agents Talk Too Much

**So I gave them a harness.**

Put Claude Code and Codex in the same room and they will happily discuss, plan, review each other and rewrite your project. This tool lets them do all of that, except the last part. Agents only *propose*. The harness checks every proposal, runs what the rules allow in a draft copy, and nothing reaches your files until you type `/apply`.

```
you     /new Add a Clear button to the form
lead    splits the work into numbered requirements        (Codex)
coder   reads the files, writes the change in a draft     (Claude Code)
lead    reads the result, asks for a fix if one is needed
you     /changes task_1     read the diff
you     /apply task_1       now it is in your project
```

## Install

```bash
uv tool install git+https://github.com/LeThuong2209/agent-harness
```

That is the whole installation: `uv` brings its own Python 3.13, keeps everything in a separate environment, and puts the `harness` command on your machine.

**Before you start, you need:**

- macOS or Linux. For Windows, skip to [Windows](#windows).
- [uv](https://docs.astral.sh/uv/getting-started/installation/), for example `brew install uv`.
- Access to this repository. It is private: ask the owner for an invitation, then run `gh auth login` and `gh auth setup-git` once.
- [Claude Code](https://code.claude.com/docs) and/or the [Codex CLI](https://github.com/openai/codex), installed and signed in **with your own account**. With both, Codex leads and Claude writes; with only one, it plays both parts. Last tested with Claude Code 2.1.358 and Codex 0.180.0.

On Linux, Codex isolates itself with user namespaces, which some distributions block. If Codex cannot start, check that `bwrap --ro-bind / / true` works (package `bubblewrap`), or use Claude Code alone.

If your shell cannot find `harness`, run `uv tool update-shell` and open a new terminal.

| | |
| --- | --- |
| Update | `uv tool upgrade agent-harness` |
| Remove | `uv tool uninstall agent-harness` |

### Windows

On Windows the harness runs inside Docker, so there is nothing to set up by hand.

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it. It may ask you to restart the computer.
2. On this repository's page choose **Code > Download ZIP**, and extract it.
3. Open the `windows` folder and double-click `install.cmd`. Windows may warn about an unknown publisher; choose **More info > Run anyway**.
4. Open a new PowerShell window, go to your project and type `harness`:

   ```powershell
   cd C:\code\my-app
   harness
   ```

The first time, it asks you to sign in to Claude Code and/or Codex: it shows a link or a code to use in your browser. `harness login` adds another account later.

Windows drives do not show file permissions to Docker, so the harness cannot tell who may change its configuration, and asks you:

```
[1] Allow once  [2] Always allow this folder  [n] No:
```

*Allow once* asks again the next time you open the project. *Always allow* remembers that one folder.

To update, download the ZIP again and run `install.cmd` again. To remove everything, including your sign-ins: `docker image rm agent-harness`, `docker volume rm agent-harness-home`, and delete `%LOCALAPPDATA%\agent-harness`.

> **Not yet tried on a real Windows computer.** Everything inside the container has been tested; the Windows scripts have only been checked in part. Please report what breaks. Agents cannot run tests (`--sandbox`) in this version.

If you already use WSL2, you can install the harness there as on Linux instead.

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
Not visible to agents:
  node_modules/
  public/
...
Create these two files? [y/N]
```

**Read that list before you answer `y`.** Secrets are recognised by file name only (`.env`, `*.pem`, `credentials*` and similar). A password inside an ordinary source file looks like ordinary source code.

Then tell the agents what you want, in any language:

```
/new Make the header sticky and keep it readable on a phone
```

Next time, `harness` opens the project straight away, from any folder inside it. A project that is a git repository, with your work committed, is the best place to start.

## Commands

Inside a session every command starts with `/`.

| Command | What it does |
| --- | --- |
| `/new <request>` | Start a task in plain words |
| `/say <agent> <task> <text>` | Add something to a running task |
| `/changes <task>` | Show everything the agents changed in the draft |
| `/apply <task>` | Copy the draft you just read into your project |
| `/discard <task>` | Throw the draft away |
| `/checkpoints`, `/rollback <checkpoint>` | List what was applied, and undo it |
| `/pending`, `/approve <id>`, `/deny <id>` | Answer an agent that asks for permission |
| `/pause <agent>`, `/resume <agent>`, `/kill <agent>` | Stop one agent, for now or for good |
| `/usage` | Calls and tokens, per task and per model |
| `/raise-tokens <task> <n>`, `/raise-calls <task> <n>` | Let a task that hit its limit go on |
| `/help`, `/quit` | Everything else, and the way out |

From your shell:

| Command | What it does |
| --- | --- |
| `harness` | Open the project, or set it up the first time |
| `harness init` | Only create the configuration |
| `harness --task-file request.md` | Start with a longer request from a file |
| `harness --resume <task>` | Pick up a draft you left without applying |
| `harness --no-tui` | Plain text instead of the split screen |
| `harness verify .harness/audit/work.log` | Check that the log was not altered |

## Configuration

Setup creates two files in your project. They are yours: agents can neither read nor write them, and the harness never overwrites them.

- **`harness.policy.yaml`** says what each role may read, write and run. Anything not listed is denied, and `forbidden_paths` always wins.
- **`harness.yaml`** names the agents, their models, and the limits every task gets: by default 14 model calls, 50,000 tokens and 15 minutes. A small change to a small web page has used about 40,000 tokens, so raise `max_tokens` for bigger work.

Logs, drafts and backups live in `.harness/`, which git ignores on its own.

### Letting agents run your tests

By default no command really runs. For Python projects, agents can run `pytest` inside a locked-down Docker container:

1. In a checkout of this repository, build the image: `docker build -t harness-sandbox sandbox`
2. Get its id: `docker image inspect --format '{{.Id}}' harness-sandbox`
3. Next to `harness.policy.yaml`, create `sandbox.yaml` and make it private with `chmod 600 sandbox.yaml`:

   ```yaml
   image: sha256:<the id from step 2>
   programs: {pytest: /usr/local/bin/pytest}
   # Only if Docker cannot be reached (common with Docker Desktop):
   # docker_host: unix:///Users/<you>/.docker/run/docker.sock
   # On Linux and WSL2, where Docker is usually installed here:
   # docker: /usr/bin/docker
   ```
4. Start with `harness --sandbox`

The image holds `pytest` and nothing else, so tests that import other packages need an image of your own.

## How it keeps you in charge

```
agent ── proposes ──▶ bus ──▶ gateway ──▶ policy ──▶ allow │ deny │ ask you
                                 │
                                 ├──▶ draft copy ── /changes, /apply ──▶ your project
                                 └──▶ audit log
```

- **One door.** The agents' own file and shell tools are switched off. Every read, write and command goes through the gateway.
- **Denied unless allowed.** Some things can never be granted, such as pushing to git, reading secrets or changing the policy.
- **You apply exactly what you read.** If the draft changes after `/changes`, `/apply` refuses it.
- **You can go back.** Each apply leaves a checkpoint for `/rollback`.
- **Files and web pages are data, not orders.** What agents read is marked as untrusted. List risky folders under `taint_on_read` in the policy, and once an agent has read from them its commands need your approval.
- **No endless chatter.** Calls, tokens, time and message hops are all capped, and a task that reaches a limit waits for you.
- **A log you can check.** Every decision is written to an append-only log with a hash chain.

## Good to know

- **Your files go to the model providers.** Whatever agents may read is sent to Anthropic or OpenAI through your own account and counts towards your own limits. The harness has no server and collects nothing.
- **Do not share one account.** Everyone who uses the harness signs in with their own.
- **Read the diff.** The harness controls what agents can touch, not whether their code is right.
- **Check a downloaded project first.** If it already contains a `harness.yaml`, the harness uses it without asking, so read it and its policy before you start.
- **The log has a limit.** Removing the last lines goes unnoticed unless you saved an anchor elsewhere (`harness verify <log> --anchor <N>:<HASH>`).
- Agents work one after another, not in parallel. A draft holds up to 50 MB, 10 MB per file.
- Installing packages and committing are not carried out for agents. You do that yourself.
- `/help` inside a session is in Vietnamese for now. The table above covers the everyday commands.

## Development

```bash
git clone https://github.com/LeThuong2209/agent-harness && cd agent-harness
python3.13 -m venv venv && source venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

The tests never call a model, Docker or the network. `bin/harness` runs the checkout itself.

The code is in `harness/`, ready-made policies for two and four roles in `policy/`, the test image in `sandbox/`, and the Docker version for Windows in `windows/`. For scripted sessions, other roles (document reader, verifier) and local models through Ollama, see `harness run` in `harness --help`.

---

A private project. Please ask the owner before sharing or reusing it.
