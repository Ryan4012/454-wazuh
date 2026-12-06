#!/usr/bin/env python3
"""
clone VMs from a Proxmox template via the REST API.

USAGE
  export PROXMOX_HOST=cuci-pve-01.your.domain
  export PROXMOX_USER='kevin@pve'
  export PROXMOX_TOKEN_ID=provisioner
  export PROXMOX_TOKEN_SECRET='xxxxxxxx-....'

  # What's already in our pool?
  ./provision_vm.py --list

  # Plan 3 agents without calling the API
  ./provision_vm.py --count 3 --dry-run

  # 3 agents, defaults (2 cores, 2 GB RAM, template's disk size)
  ./provision_vm.py --count 3

  # 2 bigger ones with a custom role name
  ./provision_vm.py --count 2 --role web --cores 4 --memory 4096 --disk-grow 10

  # Exactly one, exact name (Week 3 behaviour still works)
  ./provision_vm.py --name 454Proj-agent-99

  # Create VMs but DON'T install the Wazuh agent (enrollment is on by default)
  ./provision_vm.py --count 2 --no-enroll

PER-VM SEQUENCE
  1. GET  /cluster/nextid                       -> a free VM ID
  2. POST /nodes/{node}/qemu/{tmpl}/clone       -> starts clone, returns a UPID
  3. GET  /nodes/{node}/tasks/{upid}/status     -> poll until the clone finishes
  4. POST /nodes/{node}/qemu/{id}/config        -> set cores / memory / tags
  5. PUT  /nodes/{node}/qemu/{id}/resize        -> grow disk (optional)
  6. POST /nodes/{node}/qemu/{id}/status/start  -> power on
  7. GET  /nodes/{node}/qemu/{id}/agent/
          network-get-interfaces                -> poll until it reports an IP

THEN, once for the whole batch (Week 7 hook):
  8. ansible-playbook <PLAYBOOK> --limit <every new VM that got an IP>
     -> installs + enrolls the Wazuh agent, so one command goes from
        "no VM" to "Active on the dashboard".

Configuration (4, 5) happens AFTER the clone task completes and BEFORE start.
Changing hardware on a running VM is partly possible but inconsistent — some
changes apply live, some silently wait for the next reboot. Setting everything
while the VM is off means what we asked for is what boots.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

NAME_PREFIX = "454Proj"
POOL = "CSUF"
TEMPLATE_VMID = 70012
NODE = "cuci-pve-01"
TAGS = "csuf;projects"
DISK = "scsi0"

# defaults
DEFAULT_ROLE = "agent"
DEFAULT_CORES = 2
DEFAULT_MEMORY_MB = 2048

# guard rails
MAX_COUNT = 10
MAX_CORES = 4
MAX_MEMORY_MB = 8192
MAX_DISK_GROW_GB = 50

CLONE_TIMEOUT = 300
IP_TIMEOUT = 180

# Week 7 hook: the playbook that enrolls new VMs, relative to the kit folder.
# If your team switched to the role-based playbook, change this path.
PLAYBOOK = "playbooks/wazuh-agent-role.yml"
# The kit folder (this file lives in <kit>/scripts/). Ansible only reads
# ansible.cfg from the folder it runs in, so the playbook runs from here.
KIT_DIR = Path(__file__).resolve().parent.parent


class ProxmoxAPI:
    """Thin wrapper over the Proxmox REST API using API-token auth."""

    def __init__(self, host, user, token_id, token_secret, verify=False):
        self.base = f"https://{host}:8006/api2/json"
        self.session = requests.Session()
        self.session.verify = verify
        # Format is exact: PVEAPIToken=USER@REALM!TOKENID=SECRET
        self.session.headers["Authorization"] = (
            f"PVEAPIToken={user}!{token_id}={token_secret}"
        )

    def _request(self, method, path, fatal=True, **kwargs):
        url = f"{self.base}{path}"
        resp = self.session.request(method, url, timeout=30, **kwargs)
        if resp.ok:
            return resp.json().get("data")
        if not fatal:
            return None
        if resp.status_code == 401:
            sys.exit(
                "ERROR 401: token rejected. Check PROXMOX_USER includes the realm "
                "and that the secret is correct."
            )
        if resp.status_code == 403:
            sys.exit(
                f"ERROR 403: token lacks permission for {method} {path}.\n"
                "See the PERMISSIONS NOTE at the bottom of this file."
            )
        sys.exit(f"ERROR {resp.status_code} on {method} {path}: {resp.text}")

    def get(self, path, **kw):
        return self._request("GET", path, **kw)

    def post(self, path, **kw):
        return self._request("POST", path, **kw)

    def put(self, path, **kw):
        return self._request("PUT", path, **kw)


# Inventory helpers
def pool_vms(api):
    """Return [{vmid, name, status}] for every VM in our pool.

    Reads the pool's member list rather than every VM on the node, so this
    works with a token scoped only to /pool/CSUF.
    """
    data = api.get(f"/pools/{POOL}") or {}
    return [
        {"vmid": m.get("vmid"), "name": m.get("name", ""), "status": m.get("status", "?")}
        for m in data.get("members", [])
        if m.get("type") == "qemu"
    ]


def next_names(existing_names, role, count):
    """Generate `count` new names that don't collide with existing ones.

    Pattern: 454Proj-<role>-NN. We find the highest NN already used for this
    role and continue from there, so re-running --count 3 after a previous
    --count 3 gives -04..-06 instead of colliding with -01..-03.
    Gaps left by deleted VMs are NOT refilled, numbers only go up, so a name
    never silently refers to a different machine than it used to.
    """
    pattern = re.compile(rf"^{re.escape(NAME_PREFIX)}-{re.escape(role)}-(\d+)$")
    used = [int(m.group(1)) for n in existing_names if (m := pattern.match(n))]
    start = max(used, default=0) + 1
    return [f"{NAME_PREFIX}-{role}-{i:02d}" for i in range(start, start + count)]



def next_vmid(api, claimed):
    """Ask the cluster for a free VM ID, skipping any we already claimed this run.
    """
    for _ in range(20):
        vmid = int(api.get("/cluster/nextid"))
        if vmid not in claimed:
            return vmid
        candidate = max(claimed) + 1
        if api.get("/cluster/nextid", params={"vmid": candidate}, fatal=False):
            return candidate
        claimed.add(candidate)
    sys.exit("ERROR: could not find a free VM ID after 20 attempts")


def clone_template(api, new_id, name, full):
    """Start the clone. Returns a UPID (task ID), NOT a finished VM.
    """
    return api.post(
        f"/nodes/{NODE}/qemu/{TEMPLATE_VMID}/clone",
        data={"newid": new_id, "name": name, "pool": POOL, "full": int(full), "target": NODE},
    )


def wait_for_task(api, upid, timeout, label):
    """Poll a task until it stops. Checks BOTH fields:
      status     -> 'running' / 'stopped'   (did it finish?)
      exitstatus -> 'OK' / error string      (did it succeed?)
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = api.get(f"/nodes/{NODE}/tasks/{upid}/status")
        if st.get("status") == "stopped":
            if st.get("exitstatus") != "OK":
                raise RuntimeError(f"{label} failed: {st.get('exitstatus')}")
            return
        time.sleep(3)
    raise RuntimeError(f"{label} did not finish within {timeout}s")


def configure_vm(api, vmid, cores, memory_mb):
    """Set CPU, RAM and tags in one config call.
    """
    api.post(
        f"/nodes/{NODE}/qemu/{vmid}/config",
                data={"sockets": 1, "cores": cores, "memory": memory_mb, "tags": TAGS,
              "ciuser": "ubuntu", "ipconfig0": "ip=dhcp", "net0": "virtio,bridge=vmbr10,firewall=1", "ciupgrade": 0,
              "sshkeys": quote(Path("~/.ssh/id_ed25519.pub").expanduser().read_text().strip(), safe="")},
    )


def grow_disk(api, vmid, grow_gb):
    """Grow the virtual disk by grow_gb. Proxmox can only GROW, never shrink.

    IMPORTANT: this enlarges the virtual disk ONLY. The partition, LVM volume
    and filesystem inside the guest stay the same size until something grows
    them — exactly what happened on the Wazuh Manager VM, where we had to run
    growpart -> pvresize -> lvextend -> resize2fs by hand.

    If the template has cloud-init with its growpart module (on by default in
    Ubuntu CLOUD images), that happens automatically at first boot. If the
    template was installed from the regular Server ISO, it will NOT; main()
    prints a warning after any run that grows disks.
    """
    # "+NG" means "grow by N GB". Without the "+" it is an absolute target size.
    api.put(f"/nodes/{NODE}/qemu/{vmid}/resize", data={"disk": DISK, "size": f"+{grow_gb}G"})


def start_vm(api, vmid):
    return api.post(f"/nodes/{NODE}/qemu/{vmid}/status/start")


def wait_for_ip(api, vmid, timeout):
    """Poll the QEMU guest agent until the VM reports an IPv4 address.

    Requires qemu-guest-agent installed in the template AND the agent option
    enabled in Proxmox (VM -> Options -> QEMU Guest Agent). Both, separately.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = api.get(
            f"/nodes/{NODE}/qemu/{vmid}/agent/network-get-interfaces", fatal=False
        )
        for iface in (data or {}).get("result", []):
            if iface.get("name") == "lo":
                continue
            for addr in iface.get("ip-addresses", []):
                if addr.get("ip-address-type") == "ipv4":
                    return addr["ip-address"]
        time.sleep(5)
    return None


def provision_one(api, name, cfg, claimed):
    """Run the full sequence for one VM. Returns a result dict for the summary."""
    result = {"name": name, "vmid": None, "ip": None, "ok": False, "error": None}
    try:
        vmid = next_vmid(api, claimed)
        claimed.add(vmid)
        result["vmid"] = vmid

        print(f"  [{name}] cloning template {TEMPLATE_VMID} -> {vmid}")
        upid = clone_template(api, vmid, name, cfg.full)
        wait_for_task(api, upid, CLONE_TIMEOUT, "clone")

        print(f"  [{name}] configuring {cfg.cores} cores, {cfg.memory} MB")
        configure_vm(api, vmid, cfg.cores, cfg.memory)

        if cfg.disk_grow:
            print(f"  [{name}] growing {DISK} by {cfg.disk_grow} GB")
            grow_disk(api, vmid, cfg.disk_grow)

        print(f"  [{name}] starting")
        wait_for_task(api, start_vm(api, vmid), 120, "start")

        print(f"  [{name}] waiting for guest agent")
        result["ip"] = wait_for_ip(api, vmid, IP_TIMEOUT)
        result["ok"] = True
    except RuntimeError as e:
        result["error"] = str(e)
        print(f"  [{name}] FAILED: {e}")
    return result


def enroll(names, ask_sudo):
    """Run the Wazuh playbook against ONLY the VMs this run created.

    --limit is what keeps a 1-VM run from re-touching every agent in the pool.
    The dynamic inventory asks Proxmox for the live VM list, so VMs created
    seconds ago are already in it; the inventory filters and the playbook's
    SAFETY assert still apply on top of --limit.
    Returns True if the playbook succeeded.
    """
    cmd = ["ansible-playbook", PLAYBOOK, "--limit", ",".join(names)]
    if ask_sudo:
        cmd.append("-K")
    print(f"\nEnrolling {len(names)} VM(s) in Wazuh: {', '.join(names)}")
    print(f"  running: {' '.join(cmd)}   (from {KIT_DIR})\n")

    if not shutil.which("ansible-playbook"):
        print("  ansible-playbook not found on PATH. Run `pipx ensurepath`, open a")
        print("  new terminal, then run the command above from the kit folder.")
        return False
    if not (KIT_DIR / PLAYBOOK).is_file():
        print(f"  {KIT_DIR / PLAYBOOK} not found. Fix PLAYBOOK at the top of this script.")
        return False

    # stdin/stdout are inherited, so Ansible's output streams live and a -K
    # password prompt still works.
    return subprocess.run(cmd, cwd=KIT_DIR).returncode == 0

# CLI
def validate(args):
    """Fail fast on bad input before any API call."""
    if args.name and args.count != 1:
        sys.exit("--name sets one exact name; don't combine it with --count")
    if args.name and not args.name.startswith(NAME_PREFIX + "-"):
        sys.exit(f"REFUSING: name must start with '{NAME_PREFIX}-' (got '{args.name}')")
    if not re.fullmatch(r"[a-z0-9]+", args.role):
        sys.exit("--role must be lowercase letters/digits only (it becomes part of a hostname)")
    if not 1 <= args.count <= MAX_COUNT:
        sys.exit(f"--count must be 1..{MAX_COUNT} (shared host — raise MAX_COUNT deliberately)")
    if not 1 <= args.cores <= MAX_CORES:
        sys.exit(f"--cores must be 1..{MAX_CORES}")
    if not 512 <= args.memory <= MAX_MEMORY_MB:
        sys.exit(f"--memory must be 512..{MAX_MEMORY_MB} MB")
    if not 0 <= args.disk_grow <= MAX_DISK_GROW_GB:
        sys.exit(f"--disk-grow must be 0..{MAX_DISK_GROW_GB} GB")


def main():
    start_total_time = time.monotonic()
    ap = argparse.ArgumentParser(description="Clone VMs from a Proxmox template.")
    ap.add_argument("--list", action="store_true", help="list VMs in our pool and exit")
    ap.add_argument("--count", type=int, default=1, help="how many VMs to create")
    ap.add_argument("--role", default=DEFAULT_ROLE, help="name segment, e.g. agent -> 454Proj-agent-01")
    ap.add_argument("--name", help="one exact name instead of auto-numbering")
    ap.add_argument("--cores", type=int, default=DEFAULT_CORES)
    ap.add_argument("--memory", type=int, default=DEFAULT_MEMORY_MB, help="RAM in MB")
    ap.add_argument("--disk-grow", type=int, default=10, help="grow boot disk by N GB")
    ap.add_argument("--full", action="store_true", help="full clone instead of linked")
    ap.add_argument("--dry-run", action="store_true", help="print the plan, call nothing")
    ap.add_argument("--no-enroll", action="store_true",
                    help="create the VMs but skip the Wazuh agent playbook")
    ap.add_argument("--ask-sudo", action="store_true",
                    help="pass -K to ansible-playbook (only if the template's user needs a sudo password)")
    args = ap.parse_args()

    if not args.list:
        validate(args)

    if args.dry_run and not args.list:
        names = [args.name] if args.name else [
            f"{NAME_PREFIX}-{args.role}-NN (+{i})" for i in range(args.count)
        ]
        print("DRY RUN — no API calls will be made\n")
        print(f"  template : {TEMPLATE_VMID} on {NODE}")
        print(f"  pool     : {POOL}    tags: {TAGS}")
        print(f"  per VM   : {args.cores} cores, {args.memory} MB RAM, "
              f"disk {'+' + str(args.disk_grow) + ' GB' if args.disk_grow else 'unchanged'}, "
              f"{'full' if args.full else 'linked'} clone")
        print(f"  VMs ({args.count}):")
        for n in names:
            print(f"    - {n}")
        if not args.name:
            print("\n  NN continues from the highest existing number for this role.")
        print(f"\n  then     : {'skip enrollment (--no-enroll)' if args.no_enroll else 'ansible-playbook ' + PLAYBOOK + ' --limit <new VMs>'}")
        return

    required = ["PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_ID", "PROXMOX_TOKEN_SECRET"]
    missing = [v for v in required if not os.environ.get(v)]
    if missing:
        sys.exit(f"Missing environment variables: {', '.join(missing)}")

    api = ProxmoxAPI(*(os.environ[v] for v in required))
    existing = pool_vms(api)

    if args.list:
        print(f"VMs in pool {POOL}:")
        for vm in sorted(existing, key=lambda v: v["name"]):
            print(f"  {vm['vmid']:>6}  {vm['status']:<8}  {vm['name']}")
        print(f"\n{len(existing)} total")
        return

    names = [args.name] if args.name else next_names(
        [vm["name"] for vm in existing], args.role, args.count
    )
    if args.name and args.name in {vm["name"] for vm in existing}:
        sys.exit(f"REFUSING: {args.name} already exists in pool {POOL}")

    print(f"Provisioning {len(names)} VM(s) in pool {POOL}: {', '.join(names)}\n")

    claimed = {vm["vmid"] for vm in existing}
    results = []
    t0 = time.time()
    for name in names:
        results.append(provision_one(api, name, args, claimed))
        print()
    elapsed = time.time() - t0

    # Summary evidence for the midterm report.
    print("=" * 62)
    print(f"{'NAME':<22} {'VMID':>6}  {'IP':<16} RESULT")
    print("-" * 62)
    for r in results:
        status = "ok" if r["ok"] and r["ip"] else ("no IP" if r["ok"] else "FAILED")
        print(f"{r['name']:<22} {str(r['vmid'] or '-'):>6}  {r['ip'] or '-':<16} {status}")
    print("=" * 62)
    ok = sum(1 for r in results if r["ok"] and r["ip"])
    print(f"{ok}/{len(results)} fully up in {elapsed:.0f}s "
          f"({elapsed / max(len(results), 1):.0f}s per VM)")

    if args.disk_grow:
        print(f"\nNOTE: virtual disks were grown by {args.disk_grow} GB. If the template")
        print("lacks cloud-init growpart, the guest filesystem has NOT grown — check")
        print("`df -h /` on one VM before assuming the space is usable.")

    # hook: enroll every VM that came up with an IP. 
    up = [r["name"] for r in results if r["ok"] and r["ip"]]
    skipped = [r["name"] for r in results if r["name"] not in up]
    enrolled = True
    if up and args.no_enroll:
        print("\n--no-enroll set. To enroll later, from the kit folder:")
        print(f"  ansible-playbook {PLAYBOOK} --limit {','.join(up)}")
    elif up:
        if skipped:
            print(f"\nNot enrolling (no IP or failed): {', '.join(skipped)}")
        enrolled = enroll(up, args.ask_sudo)
        print("\n" + ("Enrollment OK. Check the dashboard: https://10.0.0.155 -> Agents"
                      if enrolled else
                      f"Enrollment FAILED. The VMs exist; fix the error above, then rerun:\n"
                      f"  ansible-playbook {PLAYBOOK} --limit {','.join(up)}"))
    end_total_time = time.monotonic()
    print(f"\nTotal Time (s): {end_total_time - start_total_time:.2f} seconds")
    sys.exit(0 if ok == len(results) and enrolled else 1)


if __name__ == "__main__":
    main()

# --------------------------------------------------------------------------
# PERMISSIONS NOTE
#
# The read-only PVEAuditor token used by the Ansible inventory CANNOT do this.
# Minimum privileges on /pool/CSUF for a separate provisioning token:
#
#   VM.Clone                  clone the template
#   VM.Config.CPU             set cores/sockets           (Week 4)
#   VM.Config.Memory          set RAM                     (Week 4)
#   VM.Config.Disk            resize the disk             (Week 4)
#   VM.Config.Options         set tags
#   VM.PowerMgmt              start the VM
#   VM.Monitor                query the guest agent
#   VM.Audit + Pool.Audit     read pool membership for --list / naming
#   Datastore.AllocateSpace   (on the storage) create/grow disks
#
# Keep this token SEPARATE from the read-only inventory token.
# --------------------------------------------------------------------------
