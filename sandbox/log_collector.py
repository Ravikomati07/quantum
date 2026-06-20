"""
======================================================================

Log Collector

Loads exported sandbox logs and passes them to the
Behavior Parser.

======================================================================
"""

from pathlib import Path

from sandbox.behavior_parser import BehaviorParser


class LogCollector:

    def __init__(self):

        self.parser = BehaviorParser()

    # ==========================================================
    # Verify Log
    # ==========================================================

    def exists(

        self,

        log_file

    ):

        return Path(

            log_file

        ).exists()

    # ==========================================================
    # Collect
    # ==========================================================

    def collect(

        self,

        log_file

    ):

        if not self.exists(

            log_file

        ):

            raise FileNotFoundError(

                f"Log file not found : {log_file}"

            )

        return self.parser.run(

            log_file

        )
        # ==========================================================
    # Print Report
    # ==========================================================

    def print_report(

        self,

        report

    ):

        print()

        print("=" * 65)

        print("DYNAMIC ANALYSIS")

        print("=" * 65)

        print()

        for key, value in report.items():

            print(

                f"{key:25}",

                ":",

                value

            )

        print()
        # ==========================================================
    # Run
    # ==========================================================

    def run(

        self,

        log_file

    ):

        report = self.collect(

            log_file

        )

        self.print_report(

            report

        )

        return report