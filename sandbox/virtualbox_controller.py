"""
======================================================================
VirtualBox Controller

Controls the VirtualBox sandbox.

Functions

• Check VirtualBox
• List VMs
• VM Status
• Start VM
• Stop VM
• Restore Snapshot

======================================================================
"""

import subprocess

from sandbox.config import (

    VM_NAME,

    SNAPSHOT_NAME,

    VBOXMANAGE

)


class VirtualBoxController:

    def __init__(self):

        self.vm = VM_NAME

        self.snapshot = SNAPSHOT_NAME

    # =============================================================

    def execute(

        self,

        arguments

    ):

        command = [

            VBOXMANAGE

        ] + arguments

        result = subprocess.run(

            command,

            capture_output=True,

            text=True

        )

        return result

    # =============================================================

    def version(self):

        return self.execute(

            [

                "--version"

            ]

        )

    # =============================================================

    def list_vms(self):

        return self.execute(

            [

                "list",

                "vms"

            ]

        )

    # =============================================================

    def list_running(self):

        return self.execute(

            [

                "list",

                "runningvms"

            ]

        )

    # =============================================================

    def vm_info(self):

        return self.execute(

            [

                "showvminfo",

                self.vm

            ]

        )

    # =============================================================

    def start(self):

        return self.execute(

            [

                "startvm",

                self.vm,

                "--type",

                "headless"

            ]

        )

    # =============================================================

    def stop(self):

        return self.execute(

            [

                "controlvm",

                self.vm,

                "poweroff"

            ]

        )

    # =============================================================

    def restore_snapshot(self):

        return self.execute(

            [

                "snapshot",

                self.vm,

                "restore",

                self.snapshot

            ]

        )

    # =============================================================

    def state(self):

        info = self.vm_info()

        text = info.stdout.lower()

        if "running" in text:

            return "Running"

        elif "powered off" in text:

            return "Powered Off"

        elif "saved" in text:

            return "Saved"

        return "Unknown"
if __name__ == "__main__":

    vm = VirtualBoxController()

    print()

    print("=" * 70)

    print("VIRTUALBOX TEST")

    print("=" * 70)

    print()

    print("Version")

    print(vm.version().stdout)

    print()

    print("VMs")

    print(vm.list_vms().stdout)

    print()

    print("Running")

    print(vm.list_running().stdout)