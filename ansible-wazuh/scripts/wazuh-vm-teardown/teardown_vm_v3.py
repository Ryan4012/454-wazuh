#!/usr/bin/env python3
"""Tear down project VMs: stop -> remove Wazuh agent -> delete VM -> forget SSH keys.

  python3 scripts/wazuh-vm-teardown/teardown.py                       # dry run
  python3 scripts/wazuh-vm-teardown/teardown.py --execute             # delete all project VMs
  python3 scripts/wazuh-vm-teardown/teardown.py --name 454Proj-agent-02 --execute   # just one

Only touches VMs that are ALL of: named 454Proj-*, tagged projects (or 454test),
in pool CSUF, not a template, not protected, not in EXCLUDE_VMIDS.
"""
import os, sys, time, argparse, logging, subprocess
from pathlib import Path
import requests, urllib3
from proxmoxer import ProxmoxAPI
from proxmoxer.core import ResourceException
from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PREFIX = "454Proj-"
TAGS = {"projects", "454test"}                    # a VM needs at least one of these
POOL = "CSUF"
EXCLUDE_VMIDS = {1011, 1067}                      # manager + workstation VMIDs
TASK_TIMEOUT = 300

logging.basicConfig(filename=Path(__file__).parent / "teardown.log", level=logging.INFO,
                    format="%(asctime)s %(message)s")

def log(msg):
    print(msg)
    logging.info(msg)

def env(*names, default=None):
    """First non-empty env var among names. PVE_* (.env) or PROXMOX_* (~/.bashrc
    + keyring, same as provision_vm.py) both work."""
    for n in names:
        if os.environ.get(n):
            return os.environ[n]
    return default

# ---------- Proxmox ----------
def connect():
    return ProxmoxAPI(
        env("PVE_HOST", "PROXMOX_HOST"),
        user=env("PVE_USER", "PROXMOX_USER"),
        token_name=env("PVE_TOKEN_NAME", "PROXMOX_TOKEN_ID"),
        token_value=env("PVE_TOKEN_VALUE", "PROXMOX_TOKEN_SECRET"),
        verify_ssl=False,
    )

def find_targets(px, only_names=None):
    targets = []
    for vm in px.cluster.resources.get(type="vm"):
        tags = set((vm.get("tags") or "").replace(",", ";").split(";"))
        if (vm.get("name", "").startswith(PREFIX)
                and tags & TAGS
                and vm.get("pool") == POOL
                and not vm.get("template")
                and vm["vmid"] not in EXCLUDE_VMIDS
                and (not only_names or vm["name"] in only_names)):
            targets.append(vm)
    return targets

def is_protected(px, vm):
    cfg = px.nodes(vm["node"]).qemu(vm["vmid"]).config.get()
    return bool(int(cfg.get("protection", 0)))

def get_ips(px, vm):
    """IPv4 addresses from the guest agent. Must run BEFORE the VM is stopped.
    Ansible connects by IP, so known_hosts entries are stored under the IP."""
    if vm["status"] != "running":
        return []
    try:
        data = px.nodes(vm["node"]).qemu(vm["vmid"]).agent("network-get-interfaces").get()
    except Exception:
        return []
    return [a["ip-address"]
            for iface in (data or {}).get("result", []) if iface.get("name") != "lo"
            for a in iface.get("ip-addresses", []) if a.get("ip-address-type") == "ipv4"]

def wait_task(px, node, upid, timeout=TASK_TIMEOUT):
    start = time.time()
    while time.time() - start < timeout:
        st = px.nodes(node).tasks(upid).status.get()
        if st["status"] == "stopped":
            return st.get("exitstatus") == "OK"
        time.sleep(2)
    return False

def stop(px, vm):
    if vm["status"] != "running":
        return True
    try:
        upid = px.nodes(vm["node"]).qemu(vm["vmid"]).status.stop.post()
        return wait_task(px, vm["node"], upid)
    except ResourceException as e:
        log(f"  Proxmox error stopping {vm['vmid']}: {e}")
        return False

def delete(px, vm):
    try:
        upid = px.nodes(vm["node"]).qemu(vm["vmid"]).delete(
            purge=1, **{"destroy-unreferenced-disks": 1})
        return wait_task(px, vm["node"], upid)
    except ResourceException as e:
        log(f"  Proxmox error deleting {vm['vmid']}: {e}")
        return False

# ---------- Wazuh ----------
def wazuh_login():
    base = f"https://{env('WAZUH_HOST', default='10.0.0.155')}:55000"
    r = requests.post(f"{base}/security/user/authenticate?raw=true",
                      auth=(os.environ["WAZUH_USER"], os.environ["WAZUH_PASS"]),
                      verify=False, timeout=15)
    r.raise_for_status()
    return base, {"Authorization": f"Bearer {r.text.strip()}"}

def wazuh_remove_agents(base, headers, names):
    ids = []
    for name in names:
        r = requests.get(f"{base}/agents", params={"name": name, "select": "id"},
                         headers=headers, verify=False, timeout=15)
        r.raise_for_status()
        ids += [a["id"] for a in r.json()["data"]["affected_items"]]

    if not ids:
        log("No matching Wazuh agents found.")
        return
    r = requests.delete(f"{base}/agents",
                        params={"agents_list": ",".join(ids),
                                "status": "all", "older_than": "0s"},
                        headers=headers, verify=False, timeout=30)
    r.raise_for_status()
    log(f"Removed Wazuh agents: {ids}")

# ---------- Ansible / SSH cleanup ----------
def clean_local(hosts):
    for h in hosts:
        subprocess.run(["ssh-keygen", "-R", h],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log(f"Cleaned known_hosts entries: {', '.join(hosts) or 'none'}")

# ---------- Main ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true", help="actually delete (default: dry run)")
    ap.add_argument("--name", action="append", help="only this VM (repeatable)")
    ap.add_argument("--skip-wazuh", action="store_true", help="don't remove agents from Wazuh")
    args = ap.parse_args()

    missing = [n for n in ("HOST", "USER", "TOKEN_NAME", "TOKEN_VALUE")
               if not env(f"PVE_{n}", {"TOKEN_NAME": "PROXMOX_TOKEN_ID",
                                       "TOKEN_VALUE": "PROXMOX_TOKEN_SECRET"}.get(n, f"PROXMOX_{n}"))]
    if missing:
        sys.exit(f"Missing Proxmox settings: {', '.join(missing)} (PVE_* in .env or PROXMOX_* in ~/.bashrc)")
    if not args.skip_wazuh and not (os.environ.get("WAZUH_USER") and os.environ.get("WAZUH_PASS")):
        sys.exit("Missing WAZUH_USER / WAZUH_PASS. Without them the agents stay registered and the\n"
                 "next VM with the same name is rejected as a duplicate. Set them, or pass --skip-wazuh.")

    px = connect()
    targets = []
    for vm in find_targets(px, args.name):
        if is_protected(px, vm):
            log(f"Skipping protected VM {vm['vmid']} {vm['name']}")
            continue
        targets.append(vm)

    if args.name:
        for n in set(args.name) - {vm["name"] for vm in targets}:
            print(f"Not found or out of scope: {n}")
    if not targets:
        print("No matching VMs.")
        return

    for vm in targets:
        print(f"{vm['vmid']}  {vm['name']}  {vm['status']}")

    if not args.execute:
        print("\nDry run. Re-run with --execute to delete.")
        return
    if input("Type 'yes' to delete these VMs: ") != "yes":
        sys.exit("Aborted.")

    # Log in to Wazuh BEFORE touching anything, so bad credentials stop the
    # run while every VM is still intact.
    wazuh = None
    if not args.skip_wazuh:
        try:
            wazuh = wazuh_login()
        except Exception as e:
            sys.exit(f"Wazuh login failed, nothing was changed: {e}")

    # 1. Grab IPs while VMs are still running, then stop them. Stopping first
    #    matters: a running agent whose record is deleted re-enrolls itself.
    ips = {vm["name"]: get_ips(px, vm) for vm in targets}
    stopped = []
    for vm in targets:
        if stop(px, vm):
            stopped.append(vm)
        else:
            log(f"{vm['name']} ({vm['vmid']}): stop FAILED, leaving it alone")

    # 2. Remove their agents from Wazuh.
    if wazuh and stopped:
        try:
            wazuh_remove_agents(*wazuh, [vm["name"] for vm in stopped])
        except Exception as e:
            log(f"Wazuh deregistration failed: {e}\n"
                f"  Remove by hand on the manager: sudo /var/ossec/bin/manage_agents -l / -r <ID>")

    # 3. Delete the VMs.
    deleted = []
    for vm in stopped:
        ok = delete(px, vm)
        log(f"{vm['name']} ({vm['vmid']}): {'deleted' if ok else 'FAILED'}")
        if ok:
            deleted.append(vm["name"])

    # 4. Forget their SSH host keys (by name AND by IP), so a new VM that
    #    reuses the IP doesn't hit "REMOTE HOST IDENTIFICATION HAS CHANGED".
    clean_local([h for n in deleted for h in [n, *ips.get(n, [])]])
    log(f"Done. {len(deleted)}/{len(targets)} VMs deleted.")

if __name__ == "__main__":
    main()
