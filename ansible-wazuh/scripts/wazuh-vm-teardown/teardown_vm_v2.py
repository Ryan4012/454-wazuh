#!/usr/bin/env python3
import os, sys, time, argparse, logging, subprocess
import requests, urllib3
from proxmoxer import ProxmoxAPI
from proxmoxer.core import ResourceException
from dotenv import load_dotenv
load_dotenv()
from pathlib import Path
load_dotenv(Path(__file__).parent / ".env")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PREFIX = "454Proj-"
TAG = "454test"
EXCLUDE_VMIDS = {1011, 1067}                      # manager + workstation VMIDs
INVENTORY = os.path.expanduser("~/Documents/ansible-wazuh/inventory/proxmox.yml")   # inventory path
TASK_TIMEOUT = 300

logging.basicConfig(filename="teardown.log", level=logging.INFO,
                    format="%(asctime)s %(message)s")

def log(msg):
    print(msg)
    logging.info(msg)

# ---------- Proxmox ----------
def connect():
    return ProxmoxAPI(
        os.environ["PVE_HOST"],
        user=os.environ["PVE_USER"],
        token_name=os.environ["PVE_TOKEN_NAME"], 
        token_value=os.environ["PVE_TOKEN_VALUE"],
        verify_ssl=False,
    )

def find_targets(px):
    targets = []
    for vm in px.cluster.resources.get(type="vm"):
        tags = (vm.get("tags") or "").replace(",", ";").split(";")
        if (vm.get("name", "").startswith(PREFIX)
                and TAG in tags
                and not vm.get("template")
                and vm["vmid"] not in EXCLUDE_VMIDS):
            targets.append(vm)
    return targets

def is_protected(px, vm):
    cfg = px.nodes(vm["node"]).qemu(vm["vmid"]).config.get()
    return bool(int(cfg.get("protection", 0)))

def wait_task(px, node, upid, timeout=TASK_TIMEOUT):
    start = time.time()
    while time.time() - start < timeout:
        st = px.nodes(node).tasks(upid).status.get()
        if st["status"] == "stopped":
            return st.get("exitstatus") == "OK"
        time.sleep(2)
    return False

def teardown(px, vm):
    node, vmid = vm["node"], vm["vmid"]
    try:
        if vm["status"] == "running":
            upid = px.nodes(node).qemu(vmid).status.stop.post()
            if not wait_task(px, node, upid):
                log(f"  stop failed/timed out for {vmid}")
                return False
        upid = px.nodes(node).qemu(vmid).delete(
            purge=1, **{"destroy-unreferenced-disks": 1})
        return wait_task(px, node, upid)
    except ResourceException as e:
        log(f"  Proxmox error on {vmid}: {e}")
        return False

# ---------- Wazuh ----------
def wazuh_remove_agents(names):
    base = f"https://{os.environ['WAZUH_HOST']}:55000"
    r = requests.post(f"{base}/security/user/authenticate?raw=true",
                      auth=(os.environ["WAZUH_USER"], os.environ["WAZUH_PASS"]),
                      verify=False, timeout=15)
    r.raise_for_status()
    headers = {"Authorization": f"Bearer {r.text.strip()}"}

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
def clean_local(names):
    for name in names:
        subprocess.run(["ssh-keygen", "-R", name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log(f"Cleaned known_hosts entries for {len(names)} hosts")

# ---------- Main ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--skip-wazuh", action="store_true")
    args = ap.parse_args()

    for var in ("PVE_HOST", "PVE_USER", "PVE_TOKEN_NAME", "PVE_TOKEN_VALUE"):
        if var not in os.environ:
            sys.exit(f"Missing env var: {var}")

    px = connect()
    targets = []
    for vm in find_targets(px):
        if is_protected(px, vm):
            log(f"Skipping protected VM {vm['vmid']} {vm['name']}")
            continue
        targets.append(vm)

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

    names = [vm["name"] for vm in targets]

    if not args.skip_wazuh:
        try:
            wazuh_remove_agents(names)
        except Exception as e:
            log(f"Wazuh deregistration failed: {e}")

    deleted = []
    for vm in targets:
        ok = teardown(px, vm)
        log(f"{vm['name']} ({vm['vmid']}): {'deleted' if ok else 'FAILED'}")
        if ok:
            deleted.append(vm["name"])

    clean_local(deleted)
    log(f"Done. {len(deleted)}/{len(targets)} VMs deleted.")

if __name__ == "__main__":
    main()
