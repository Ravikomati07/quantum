"""
======================================================================

Behavior Parser

Parses exported Sysmon logs and converts them into
behavioral indicators used by the Risk Engine.

Supported Events

Event ID 1  : Process Creation
Event ID 3  : Network Connection
Event ID 7  : Image Loaded
Event ID 11 : File Created
Event ID 12 : Registry Object Created
Event ID 13 : Registry Value Set
Event ID 22 : DNS Query

======================================================================
"""

import xml.etree.ElementTree as ET


class BehaviorParser:

    def __init__(self):

        pass

    # ==========================================================
    # Parse XML Log
    # ==========================================================

    def parse(

        self,

        xml_file

    ):

        tree = ET.parse(

            xml_file

        )

        root = tree.getroot()

        report = {

            "processes_created": 0,

            "files_created": 0,

            "registry_changes": 0,

            "network_connections": 0,

            "dns_queries": 0,

            "powershell_execution": False,

            "cmd_execution": False,

            "process_injection": False,

            "persistence_detected": False,

            "ransomware_behavior": False

        }

        return self.extract(

            root,

            report

        )
        # ==========================================================
    # Extract Behaviour
    # ==========================================================

    def extract(

        self,

        root,

        report

    ):

        for event in root.iter():

            tag = event.tag.lower()

            if "eventid" in tag:

                try:

                    event_id = int(

                        event.text

                    )

                except:

                    continue

                # ----------------------------------------------

                if event_id == 1:

                    report["processes_created"] += 1

                elif event_id == 3:

                    report["network_connections"] += 1

                elif event_id == 11:

                    report["files_created"] += 1

                elif event_id in (12, 13):

                    report["registry_changes"] += 1

                elif event_id == 22:

                    report["dns_queries"] += 1

        return report
        # ==========================================================
    # Detect Suspicious Behaviour
    # ==========================================================

    def detect(

        self,

        report

    ):

        if report["registry_changes"] > 5:

            report["persistence_detected"] = True

        if report["dns_queries"] > 20:

            report["ransomware_behavior"] = True

        return report
        # ==========================================================
    # Run
    # ==========================================================

    def run(

        self,

        xml_file

    ):

        report = self.parse(

            xml_file

        )

        report = self.detect(

            report

        )

        return report
if __name__ == "__main__":

    parser = BehaviorParser()

    result = parser.run(

        "sandbox/logs/sysmon.xml"

    )

    print(result)