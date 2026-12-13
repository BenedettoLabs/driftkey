# Driftkey

Agentless, on-demand host triage. Driftkey connects to a machine over SSH, runs
read-only checks for attacker behavior, compares the machine to its known-good
baseline, and explains what changed in plain English.

> **Status:** early development (milestone 1 of 6). Not ready for production use.

## How it works

1. **Connect** over SSH with your existing keys. Nothing is installed on the target.
2. **Collect** facts with a fixed allowlist of read-only commands.
3. **Check** for attacker techniques (mapped to MITRE ATT&CK) and diff against the host's baseline.
4. **Explain** findings with the AI model of your choice: Claude, any OpenAI-compatible API, or a local model.

## Quick start (development)

```sh
make build
./bin/driftkey scan myserver          # any host alias from ~/.ssh/config
./bin/driftkey scan admin@10.0.0.5:22
```

Driftkey pins each host's SSH key on first contact in
`~/.local/share/driftkey/known_hosts` and refuses to connect if it changes.

## Test lab (macOS)

The lab runs Ubuntu target VMs on your Mac with [Lima](https://lima-vm.io/):

```sh
brew install go lima
lab/lab.sh up          # create and provision lab-web and lab-db
lab/lab.sh scan web    # build driftkey and scan the web VM
lab/lab.sh destroy     # remove the lab VMs
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Driftkey is built by Benedetto Labs.
