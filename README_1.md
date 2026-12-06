# CPSC 454: Self-Provisioning Wazuh Monitoring on a Private Proxmox Cloud

One command creates project VMs on the club's shared Proxmox cluster and enrolls
each one in our Wazuh SIEM, with no manual steps. A second command tears VMs down
and removes every trace of them (VM, Wazuh agent record, SSH host key).

```bash
./scripts/provision_vm.py --count 2                                  # create + enroll
python3 scripts/wazuh-vm-teardown/teardown_vm_v3.py \
        --name 454Proj-agent-02 --execute                            # remove cleanly
```

Everything runs from the **workstation VM** (`454ProjWorkStation`), inside this
folder (Ansible only reads `ansible.cfg` from the current folder). Never run the
scripts with `sudo`: sudo drops the environment that holds the Proxmox settings.

---

## Architecture

| Component | Where | Role |
|---|---|---|
| Proxmox VE cluster | `cuci-pve-01`, API at `10.0.1.11:8006` | Compute (KVM), storage (qcow2 disks), networking (Linux bridges). Shared with other clubs; our VMs live in the `CSUF` resource pool. |
| Workstation (Ansible control node) | VM 1067; `vmbr10` (project network) + `vmbr11` (management network) | Runs the provisioning script, Ansible and teardown. Also monitored by its own Wazuh agent. |
| Wazuh manager (all-in-one) | VM 1011, static IP `10.0.0.155` | Manager, indexer and dashboard (`https://10.0.0.155`). Agents enroll on port 1515 and send events on 1514. |
| Template | VM 70012 `454proj-ubuntu-template` | Ubuntu 22.04 with cloud-init and the QEMU guest agent; machine ID cleared, root locked, SSH key-only. **Never boot it**: booting regenerates the machine ID that every clone would then share. |
| Agent VMs | `454Proj-<role>-NN`, project network `vmbr10` | Created on demand; each runs a Wazuh agent in group `cpsc454`. |

## What one provisioning run does

1. **Clone** template 70012 through the Proxmox API (linked clone, pool `CSUF`).
2. **Configure** each clone in one API call: CPU, RAM, tags `csuf;projects`,
   network `vmbr10`, and cloud-init settings (user `ubuntu`, the workstation's SSH
   public key, DHCP, and no package upgrade on first boot).
3. **Grow the virtual disk** by 10 GB (default; `--disk-grow N` to change).
4. **Start** the VM and wait for its IP from the QEMU guest agent.
5. **Run the playbook** `playbooks/wazuh-agent-role.yml`, limited to the new VMs:
   - wait for SSH and for cloud-init's first boot to finish;
   - grow the partition, LVM volume and filesystem into the new disk space;
   - re-check that each host is in scope (name and tag; see Scoping);
   - install and configure the agent with **Wazuh's official Ansible role**
     (`wazuh-ansible` v4.14.0), enrolled in group `cpsc454`;
   - hold the package version so an unattended upgrade can't move the agent
     past the manager;
   - confirm the agent actually **connected** (the agent's state file), not just
     that the service is running.

The run ends with `Enrollment OK`, and the VM shows as Active on the dashboard.

## Teardown

`scripts/wazuh-vm-teardown/teardown_vm_v3.py` is a dry run by default and asks
you to type `yes` before deleting. With `--execute` it:

1. logs in to the Wazuh API first (bad credentials stop the run before anything changes);
2. records each VM's IP, then stops the VMs;
3. removes their agents from Wazuh (after stopping, so a running agent can't re-enroll);
4. deletes the VMs and their disks;
5. removes their SSH host keys from `known_hosts` by name **and** IP, so a new VM
   that reuses the IP doesn't trip host-key checking.

Use `--name <vm>` (repeatable) to remove specific VMs; without it, every project
VM is targeted. Always tear down with this script rather than deleting in the
Proxmox UI, which leaves the agent record and host key behind.

## Scoping on shared infrastructure

The cluster also runs other clubs' services, so every layer independently refuses
anything outside our project:

| Check | Provision | Inventory | Playbook | Teardown |
|---|---|---|---|---|
| Name starts `454Proj-` | enforced | filter | assert | enforced |
| Tag `projects` (or `454test`) | sets it | filter | assert | enforced |
| Pool `CSUF` | sets it | group | hosts line | enforced |
| Not a template | n/a | filter | n/a | enforced |
| Not protected / not manager or workstation | n/a | n/a | n/a | enforced |

The workstation (`454ProjWorkStation`, no hyphen) and the manager never match.

---

## Setup (workstation, once)

1. **Tools:**
   ```bash
   sudo apt install -y pipx git
   pipx install --include-deps ansible
   pipx inject ansible proxmoxer requests
   ```
2. **Wazuh's agent role** (third-party code, not included in this submission):
   ```bash
   git clone --branch v4.14.0 --depth 1 https://github.com/wazuh/wazuh-ansible roles/wazuh-ansible
   ```
3. **Proxmox settings.** The API token secret is stored in the GNOME keyring, never
   in a file:
   ```bash
   secret-tool store --label='Proxmox provisioner token' service proxmox token-id provisioner
   ```
   and `~/.bashrc` contains:
   ```bash
   export PROXMOX_HOST='10.0.1.11'
   export PROXMOX_USER='<user>@<realm>'
   export PROXMOX_TOKEN_ID='provisioner'
   export PROXMOX_TOKEN_SECRET="$(secret-tool lookup service proxmox token-id provisioner 2>/dev/null)"
   ```
4. **Teardown's Wazuh login.** Copy `scripts/wazuh-vm-teardown/.env.example` to
   `.env` in the same folder, fill in the password of the `teardown` API user
   (role `agents_admin` only), and `chmod 600` it.
5. **Inventory plugin patch.** The Proxmox inventory plugin
   (`community.proxmox.proxmox`) fails on nested pools such as `Templates/Linux`.
   Our pool is not nested, so we make it skip them. Re-apply after any Ansible upgrade:
   ```bash
   F=$(find ~/.local/share/pipx/venvs/ansible -path "*community/proxmox/plugins/inventory/proxmox.py" | head -1)
   sed -i 's|        ret = self._get_json(f"{self.proxmox_url}/api2/json/pools/{pool}")|        ret = {"members": []} if "/" in pool else self._get_json(f"{self.proxmox_url}/api2/json/pools/{pool}")|' "$F"
   ```
6. **On the manager, once:** create the agent group.
   ```bash
   sudo /var/ossec/bin/agent_groups -a -g cpsc454 -q
   ```

## Files

| Path | What it is |
|---|---|
| `scripts/provision_vm.py` | Creates VMs through the Proxmox API and runs the playbook on them |
| `playbooks/wazuh-agent-role.yml` | Readiness, disk growth and scope checks around Wazuh's official agent role |
| `inventory/proxmox.yml` | Dynamic inventory: asks Proxmox for the live VM list, filtered to project VMs |
| `inventory/group_vars/all.yml` | Manager IP, agent group, login user |
| `ansible.cfg` | Points at the inventory; SSH host keys accepted on first contact, refused if they change |
| `scripts/wazuh-vm-teardown/teardown_vm_v3.py` | Clean teardown (VM, agent, host key) |
| `scripts/wazuh-vm-teardown/.env.example` | Settings teardown expects; the real `.env` is not included |

## Script options

```bash
./scripts/provision_vm.py --list                      # project VMs in the pool
./scripts/provision_vm.py --count 3 --dry-run         # show the plan, change nothing
./scripts/provision_vm.py --count 2 --role web --cores 4 --memory 4096
./scripts/provision_vm.py --name 454Proj-agent-09     # one exact name
./scripts/provision_vm.py --count 1 --no-enroll       # create without installing the agent
```

Limits per run: 10 VMs, 4 cores, 8 GB RAM, +50 GB disk (`MAX_*` at the top of the script).

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Missing environment variables` | Settings not loaded, or `sudo` used | `source ~/.bashrc`; don't use sudo |
| `ERROR 401` from Proxmox | Wrong user/realm or token secret | `PROXMOX_USER` needs `@realm`; re-store the secret |
| `501 ... /pools/Templates/...` | Inventory plugin and nested pools | Re-apply the plugin patch (Setup step 5) |
| Playbook waits on "accepts SSH" | Old host key for a reused IP | `ssh-keygen -R <ip>` (teardown does this) |
| Agent log: `Duplicate agent name` | VM deleted without teardown | Remove the old record on the dashboard |
| Agent log: `Invalid group` | `cpsc454` missing on manager | Setup step 6 |
| Install stops partway, disk full | VM created without extra disk | Recreate it; `--disk-grow` defaults to 10 GB |
| Dashboard unreachable | Workstation not on `vmbr10`, or manager IP changed | Check `ip -br a`; manager is pinned to `10.0.0.155` |

## Security notes

- No secrets are stored in this code: the Proxmox token lives in the OS keyring,
  and the Wazuh API password in a local `.env` (mode 600) that is excluded from
  this submission.
- Teardown uses a dedicated Wazuh API user limited to agent management, not the
  installer's administrator account.
- The template has root's password locked and password SSH disabled; only the
  workstation's key can log in.
- `ansible.cfg` uses `StrictHostKeyChecking=accept-new`: a changed host key is
  refused rather than silently trusted.

## Known limitations and planned work

- **Shared login account.** Ansible connects as the cloud-init `ubuntu` account,
  which people also use from the same workstation, so automated and human
  activity can't be told apart by user or source IP. A dedicated `svc-ansible`
  automation account is planned.
- **One token for read and write.** The inventory only needs read access; a
  separate read-only token would limit what a leaked inventory credential could do.
- **Plugin patch.** The nested-pool fix edits an installed Ansible collection and
  must be re-applied after upgrades until the plugin supports nested pools.
