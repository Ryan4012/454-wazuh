#teardown script

#!/usr/bin/env python3
import os, sys, time, argparse
from proxmoxer import ProxmoxAPI

PREFIX = "454Proj"
TAG = "454test"
EXCLUDE_VMIDS = {1011, 1067}   # manager + workstation

def connect():
    return ProxmoxAPI(
        os.environ["PVE_HOST"],
        user=os.environ["PVE_USER"],
        password=os.environ["PVE_PASS"],
        verify_ssl=False,
    )

def find_targets(px):
    targets = []
    for vm in px.cluster.resources.get(type="vm"):
        tags = (vm.get("tags") or "").split(";")
        if (vm.get("name", "").startswith(PREFIX)
                and TAG in tags
                and not vm.get("template")
                and vm["vmid"] not in EXCLUDE_VMIDS):
            targets.append(vm)
    return targets

def wait_task(px, node, upid, timeout=120):
    start = time.time()
    while time.time() - start < timeout:
        st = px.nodes(node).tasks(upid).status.get()
        if st["status"] == "stopped":
            return st.get("exitstatus") == "OK"
        time.sleep(2)
    return False

def teardown(px, vm):
    node, vmid = vm["node"], vm["vmid"]
    if vm["status"] == "running":
        upid = px.nodes(node).qemu(vmid).status.stop.post()
        if not wait_task(px, node, upid):
            print(f"  stop failed for {vmid}"); return False
    upid = px.nodes(node).qemu(vmid).delete(**{
        "purge": 1, "destroy-unreferenced-disks": 1})
    return wait_task(px, node, upid)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args()

    px = connect()
    targets = find_targets(px)
    if not targets:
        print("No matching VMs."); return

    for vm in targets:
        print(f"{vm['vmid']}  {vm['name']}  {vm['status']}")

    if not args.execute:
        print("\nDry run. Re-run with --execute to delete."); return
    if input("Type 'yes' to delete these VMs: ") != "yes":
        sys.exit("Aborted.")

    # TODO: Wazuh agent deregistration here (before delete)
    for vm in targets:
        ok = teardown(px, vm)
        print(f"{vm['name']}: {'deleted' if ok else 'FAILED'}")
    # TODO: Ansible inventory + known_hosts cleanup

if __name__ == "__main__":
    main()
