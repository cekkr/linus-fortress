import os
import sys
import unittest
from unittest import mock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress.containers import list_installed_packages


class InstalledPackageTests(unittest.TestCase):
    def test_dpkg_lists_installed_packages_for_the_requested_container(self):
        output = (
            "zlib1g\t1:1.2.13\tamd64\tinstalled\n"
            "curl\t7.88\tamd64\tconfig-files\n"
            "bash\t5.2\tamd64\tinstalled\n"
            "malformed\n"
        )
        with mock.patch("fortress.containers.detect_package_manager", return_value="apt") as detect, \
                mock.patch("fortress.containers.run_command", return_value=output) as command:
            manager, packages = list_installed_packages("web01")

        detect.assert_called_once_with("web01")
        command.assert_called_once_with([
            "lxc", "exec", "web01", "--", "dpkg-query", "-W",
            "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n",
        ])
        self.assertEqual(manager, "apt")
        self.assertEqual(packages, [
            {"name": "bash", "version": "5.2", "architecture": "amd64"},
            {"name": "zlib1g", "version": "1:1.2.13", "architecture": "amd64"},
        ])

    def test_rpm_retains_multiple_installed_versions_and_architectures(self):
        output = "kernel\t6.12.3\tx86_64\nlibffi\t3.4.4\ti686\nkernel\t6.12.2\tx86_64\nlibffi\t3.4.4\tx86_64\n"
        for manager in ("dnf", "yum"):
            with self.subTest(manager=manager), \
                    mock.patch("fortress.containers.detect_package_manager", return_value=manager), \
                    mock.patch("fortress.containers.run_command", return_value=output) as command:
                detected, packages = list_installed_packages()
            command.assert_called_once_with(["rpm", "-qa", "--queryformat", "%{NAME}\t%{EVR}\t%{ARCH}\n"])
            self.assertEqual(detected, manager)
            self.assertEqual([(item["name"], item["version"], item["architecture"]) for item in packages], [
                ("kernel", "6.12.2", "x86_64"), ("kernel", "6.12.3", "x86_64"),
                ("libffi", "3.4.4", "i686"), ("libffi", "3.4.4", "x86_64"),
            ])
