"""A SECOND READING of what the Python environment declares, for gate C8.7 (the dependency licence report). It prints one JSON document on standard output.

WHY IT EXISTS. tools/write_the_dependency_licence_report.py decides which Python packages are `runtime of the Python package`, `optional extra: NAME` or `development and build only` by reading the
requirements that the INSTALLED distributions declare, with importlib.metadata and packaging.requirements. A gate that asked the same code the same question would prove nothing, so this script
reads the same facts another way: it opens the METADATA files of the `*.dist-info` directories of the interpreter's site-packages itself (email.parser, a regular expression for the name, and
packaging.markers only to evaluate a marker, which is a standard and not ours), reads pyproject.toml with tomllib (not with the regular expressions of the tool), and does its own walk. It runs under
the interpreter whose environment is read (Python 3.10 or later: tomllib and packaging are needed); the gate may itself run under 3.9, so it starts this script as a child program.

WHAT IT PRINTS (all names are canonical: lower case, runs of `-`, `_`, `.` made one `-`):
  python_version              the version of the interpreter that ran this script
  names_installed             every distribution found in the site-packages directory
  requirements_by_name        for each installed distribution, the names that it requires without an extra (a requirement whose marker is false here, or names an extra, is not counted)
  runtime_names               everything reached from `dependencies` of pyproject.toml
  extra_names_by_extra        for each optional extra of pyproject.toml, everything reached from it that is not already a runtime name
  pins_that_apply_by_environment   {"python3_12": {name: version}, "python3_9": {name: version}}: the `name==version` lines of requirements-dev.txt whose marker is true for that Python version
  pins_of_pyproject           {name: version} of `dependencies` and of every optional extra of pyproject.toml

Usage: python tools/second_reading_of_the_installed_python_requirements_for_gate_c8_7.py PROJECT_ROOT
"""
import email.parser
import json
import re
import sys
import sysconfig
from pathlib import Path

import tomllib
from packaging.markers import Marker


def canonical(name):
  return re.sub(r"[-_.]+", "-", name).lower()


def read_the_name_in_front_of_a_requirement(requirement_text):
  match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement_text)
  if match is None:
    raise ValueError(f"not a requirement: {requirement_text!r}")
  return canonical(match.group(1))


def read_the_exact_pin_of_a_requirement(requirement_text):
  match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9._+!-]+)", requirement_text)
  if match is None:
    raise ValueError(f"not an exact pin: {requirement_text!r}")
  return canonical(match.group(1)), match.group(2)


def read_the_requirements_of_the_installed_distributions():
  directory_of_the_site_packages = Path(sysconfig.get_paths()["purelib"])
  requirements_by_name = {}
  for metadata_path in sorted(directory_of_the_site_packages.glob("*.dist-info/METADATA")):
    message = email.parser.Parser().parsestr(metadata_path.read_text(encoding="utf-8"))
    names_required = set()
    for line in message.get_all("Requires-Dist") or []:
      requirement_part, _, marker_part = line.partition(";")
      marker_text = marker_part.strip()
      if marker_text and not Marker(marker_text).evaluate({"extra": ""}):
        continue
      names_required.add(read_the_name_in_front_of_a_requirement(requirement_part))
    requirements_by_name[canonical(message["Name"])] = sorted(names_required)
  return requirements_by_name


def walk_from(start_names, requirements_by_name):
  reached = set()
  stack = list(start_names)
  while stack:
    name = stack.pop()
    if name in reached or name not in requirements_by_name:
      continue
    reached.add(name)
    stack.extend(requirements_by_name[name])
  return reached


def main():
  if len(sys.argv) != 2:
    print(__doc__, file=sys.stderr)
    return 2
  project_root = Path(sys.argv[1])
  pyproject = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
  requirements_by_name = read_the_requirements_of_the_installed_distributions()
  runtime_start_names = [read_the_name_in_front_of_a_requirement(text) for text in pyproject["project"]["dependencies"]]
  runtime_names = walk_from(runtime_start_names, requirements_by_name)
  extra_names_by_extra = {}
  pins_of_pyproject = dict(read_the_exact_pin_of_a_requirement(text) for text in pyproject["project"]["dependencies"])
  for extra_name, extra_requirements in sorted(pyproject["project"]["optional-dependencies"].items()):
    extra_names_by_extra[extra_name] = sorted(walk_from([read_the_name_in_front_of_a_requirement(text) for text in extra_requirements], requirements_by_name) - runtime_names)
    pins_of_pyproject.update(read_the_exact_pin_of_a_requirement(text) for text in extra_requirements)
  pins_that_apply_by_environment = {"python3_12": {}, "python3_9": {}}
  for line in (project_root / "requirements-dev.txt").read_text(encoding="utf-8").splitlines():
    text = line.strip()
    if not text or text.startswith("#"):
      continue
    pin_part, _, marker_part = text.partition(";")
    name, version = read_the_exact_pin_of_a_requirement(pin_part)
    for environment_name, python_version in (("python3_12", "3.12"), ("python3_9", "3.9")):
      if not marker_part.strip() or Marker(marker_part.strip()).evaluate({"python_version": python_version}):
        pins_that_apply_by_environment[environment_name][name] = version
  print(json.dumps({"python_version": f"{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}", "names_installed": sorted(requirements_by_name),
                    "requirements_by_name": requirements_by_name, "runtime_names": sorted(runtime_names), "extra_names_by_extra": extra_names_by_extra,
                    "pins_that_apply_by_environment": pins_that_apply_by_environment, "pins_of_pyproject": pins_of_pyproject}, sort_keys=True))
  return 0


if __name__ == "__main__":
  sys.exit(main())
