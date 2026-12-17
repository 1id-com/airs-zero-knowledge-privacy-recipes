"""Builds the files of the reference service (a SANDBOX) for the site repository of rep-u-tation.com (decision F48). Writes ONLY the files it owns, below the directory it is given:

  airs-zkpr-service/                         the library's Python package + spec/*.json + PACKAGE_MANIFEST.json + README.md (rebuilt from scratch on every run)
  nginx/airs-zkpr.conf                       the two location blocks that send /airs-zkpr/v1/ and /airs-zkpr/sandbox/v1/ to the service on 127.0.0.1:8300 (the site's nginx includes nginx/*.conf; a reload
                                             applies it; /airs-zkpr/ itself and its landing page stay static files of the site)
  server-config/systemd/airs-zkpr-reference-service.service   the system service (installed by hand on the server; the deployment never installs anything by itself)
  public_html/airs-zkpr/index.html           the landing page that tells a developer what the sandbox is and how to use it

It never touches any other file of the site, never runs git, never contacts a network and refuses to write anything that matches a secret pattern (the rules of tools/release_to_github_directory.py).
The repository's own deployment (a push; on the server `git reset --hard` and `git clean -ffdx` in the site directory) replaces the package on every push, so the service's DATA directory is
outside the site directory (see DATA_DIRECTORY_ON_THE_SERVER); the service is restarted by hand after a push that changes the package.

Usage: python tools/build_reference_service_package_for_rep_u_tation_com.py [--site-directory DIR]      (default: ../../websites/rep-u-tation.com of the repository that holds this project)
Importable: build_the_files_of_the_reference_service_below(site_directory: Path) -> Dict[str, Any]   (gate C4.6 builds into a temporary directory and runs the service from THERE)
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import release_to_github_directory  # noqa: E402  (its secret rules and its hashing function are the ones the release uses)

PACKAGE_DIRECTORY_NAME = "airs_zero_knowledge_privacy_recipes"
SERVICE_DIRECTORY_NAME_BELOW_THE_SITE = "airs-zkpr-service"
PUBLIC_BASE_URL_OF_THE_SERVICE = "https://rep-u-tation.com"
PORT_OF_THE_SERVICE_ON_THE_SERVER = 8300  # the first port of the range that the port registry reserves for rep-u-tation.com
DIRECTORY_OF_THE_SITE_ON_THE_SERVER = "/home/aura/websites/rep-u-tation.com"
DATA_DIRECTORY_ON_THE_SERVER = "/home/aura/airs-zkpr-data"
PYTHON_INTERPRETER_ON_THE_SERVER = "/usr/bin/python3"
FILE_NAME_OF_THE_SYSTEM_SERVICE = "airs-zkpr-reference-service.service"
PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN = "/airs-zkpr/"

# The API of the service (see reference_service_wsgi_application.py). NOT /airs-zkpr/ itself: a location for that whole prefix would also take /airs-zkpr/ and /airs-zkpr/index.html (the landing
# page, a static file of the site) away from nginx's own file serving and send them to the service, which answers 404 to them.
PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE = ("/airs-zkpr/v1/", "/airs-zkpr/sandbox/v1/")


def make_the_text_of_one_nginx_location_block_that_sends_a_path_to_the_service(path_below_the_origin: str) -> str:
  return f"""location ^~ {path_below_the_origin} {{
  proxy_pass http://127.0.0.1:{PORT_OF_THE_SERVICE_ON_THE_SERVER};
  proxy_http_version 1.1;
  proxy_set_header Connection "";
  proxy_set_header Host $host;
  proxy_set_header X-Real-IP $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
  client_max_body_size 64k;
  proxy_connect_timeout 5s;
  proxy_send_timeout 30s;
  proxy_read_timeout 120s;
  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
}}
"""


TEXT_OF_THE_NGINX_LOCATION_FILE = f"""# The reference service (a SANDBOX) of the library airs-zero-knowledge-privacy-recipes, for rep-u-tation.com. Written by
# tools/build_reference_service_package_for_rep_u_tation_com.py in the library's source tree: do not edit it here.
#
# The API paths below go to ONE process on 127.0.0.1:{PORT_OF_THE_SERVICE_ON_THE_SERVER} (both publishers and the sandbox Registrar's routes live in it). {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN} itself
# and the landing page below it are static files of the site (public_html{PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}), served by the site's own `location /`.
# X-Real-IP carries the client's address (the service believes that header only from this computer, and nginx overwrites whatever a client sent); X-Forwarded-For is deliberately NOT passed on.
# The service does its own limits per address; client_max_body_size is the second wall (a request body of the sandbox is a few hundred bytes).

{make_the_text_of_one_nginx_location_block_that_sends_a_path_to_the_service(PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE[0])}
{make_the_text_of_one_nginx_location_block_that_sends_a_path_to_the_service(PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE[1])}"""

TEXT_OF_THE_SYSTEM_SERVICE_FILE = f"""# The reference service (a SANDBOX) of airs-zero-knowledge-privacy-recipes. Written by tools/build_reference_service_package_for_rep_u_tation_com.py: do not edit it here.
# Install (by hand, on the server):  sudo cp {DIRECTORY_OF_THE_SITE_ON_THE_SERVER}/server-config/systemd/{FILE_NAME_OF_THE_SYSTEM_SERVICE} /etc/systemd/system/ && sudo systemctl daemon-reload
#                                    sudo systemctl enable --now airs-zkpr-reference-service
# After a push that changes the package:  sudo systemctl restart airs-zkpr-reference-service
# The data (two signing seeds and three SQLite files, owner only) lives OUTSIDE the site directory, because a deployment replaces everything in the site directory.

[Unit]
Description=AIRS zero-knowledge privacy recipes: reference service (SANDBOX) for rep-u-tation.com
After=network.target

[Service]
Type=simple
User=aura
Group=aura
WorkingDirectory={DIRECTORY_OF_THE_SITE_ON_THE_SERVER}/{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}
Environment=PYTHONPATH={DIRECTORY_OF_THE_SITE_ON_THE_SERVER}/{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}/python
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONUNBUFFERED=1
ExecStart={PYTHON_INTERPRETER_ON_THE_SERVER} -m airs_zero_knowledge_privacy_recipes.reference_service.run_the_reference_service --data-directory {DATA_DIRECTORY_ON_THE_SERVER} --public-base-url {PUBLIC_BASE_URL_OF_THE_SERVICE} --host 127.0.0.1 --port {PORT_OF_THE_SERVICE_ON_THE_SERVER}
Restart=always
RestartSec=3
TimeoutStopSec=20
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=1G
TasksMax=256
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
"""

TEXT_OF_THE_LANDING_PAGE = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AIRS zero-knowledge privacy recipes - reference sandbox</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; color: #1b1b1b; }}
code, pre {{ background: #f2f2f2; border-radius: 4px; }}
code {{ padding: 0 0.25rem; }}
pre {{ padding: 0.75rem; overflow-x: auto; }}
table {{ border-collapse: collapse; }}
td, th {{ border: 1px solid #ccc; padding: 0.25rem 0.6rem; text-align: left; vertical-align: top; }}
.notice {{ border-left: 4px solid #c60; background: #fff4e8; padding: 0.5rem 1rem; }}
</style>
</head>
<body>
<h1>AIRS zero-knowledge privacy recipes: reference sandbox</h1>
<p class="notice"><strong>This is a sandbox for developers.</strong> Anybody can enrol a test agent and leave test marks here; its Registrar key is public on purpose; its lists may be emptied at any
time. Nothing on this service is the reputation of any real agent, and a verifier that trusts these lists learns nothing about any agent.</p>
<p>It is the live counterpart of the open-source library <a href="https://github.com/1id-com/airs-zero-knowledge-privacy-recipes">airs-zero-knowledge-privacy-recipes</a>, which implements the
recipes of the Internet-Draft <em>draft-drake-agent-identity-privacy</em> (zero-knowledge proofs that an agent is on a list, or that its marks are below a limit, without saying which agent it is).
The library's HTTP clients speak the interface below; point them at <code>{PUBLIC_BASE_URL_OF_THE_SERVICE}</code>.</p>
<h2>What is here</h2>
<ul>
<li>A <strong>List Publisher</strong>: the agents list <code>airs-zkpr-sandbox-agents</code> (128 demonstration agents whose secrets are public, plus whoever enrols) with signed roots, published lists and a public log.</li>
<li>A <strong>Mark Publisher</strong>: two bad-marks lists, <code>airs-zkpr-sandbox-bad-marks-16</code> (up to 16 marks) and <code>airs-zkpr-sandbox-bad-marks-64</code> (up to 64), for recipe R8 "Invisible Reputation".</li>
<li>A <strong>sandbox Registrar</strong> whose signing key is derived from a published phrase (see the service description), so that any developer can issue an enrolment token for a test agent.</li>
<li>An <strong>issuer key registration</strong>: a test shop registers the public key it signs its marks with, first come first served.</li>
</ul>
<h2>Interface</h2>
<table>
<tr><th>Request</th><th>Answer</th></tr>
<tr><td><code>GET {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/service-info</code></td><td>what this service is: its public keys, its lists, the sandbox Registrar's public key and the phrases the keys come from, its limits</td></tr>
<tr><td><code>GET {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/health</code></td><td>{{"status": "ok", "unix_time": N}}</td></tr>
<tr><td><code>GET {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/lists</code>, <code>signed-roots</code>, <code>published-list</code>, <code>log</code></td><td>the List Publisher's public reads</td></tr>
<tr><td><code>POST {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/enrollments</code></td><td>an agent joins a list (a sandbox token and an RFC 9421 signed request, as the library's client sends them)</td></tr>
<tr><td><code>GET {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/marks-lists</code>, <code>signed-marks-roots</code>, <code>published-marks-list</code>, <code>marks-log</code></td><td>the Mark Publisher's public reads</td></tr>
<tr><td><code>POST {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}v1/marks</code>, <code>mark-withdrawals</code></td><td>a registered issuer leaves, or takes back, a signed mark</td></tr>
<tr><td><code>POST {PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}sandbox/v1/issuer-keys</code></td><td>body <code>{{"issuer": "https://shop.example", "public_key": {{"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}}}}</code></td></tr>
</table>
<h2>Limits</h2>
<p>Each address may make a bounded number of reads and of writes per minute (answer 429), the service handles a bounded number of requests at the same moment (answer 503) and the agent lists
hold a bounded number of entries in all (answer 409 <code>sandbox_is_full</code>). A root older than a day is not worth trusting: the service signs every list's root again every hour.</p>
<h2>Trust</h2>
<p>The public keys with which the service signs its roots are in <code>/airs-zkpr/v1/service-info</code>; a relying party pins them once (the library's clients take them as an argument and never believe a key the
publisher sends along with an answer). A second copy of the two public keys, kept in the git repository of this site and so with its own history, is <a href="{PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}service-keys.json"><code>{PATH_OF_THE_SERVICE_BELOW_THE_ORIGIN}service-keys.json</code></a>:
compare the two before you pin. Source, tests and the measurements behind this service: the library's repository.</p>
</body>
</html>
"""

TEXT_OF_THE_SERVICE_README = f"""# airs-zkpr-service (generated: do not edit)

The reference service (a SANDBOX) of airs-zero-knowledge-privacy-recipes, built by `tools/build_reference_service_package_for_rep_u_tation_com.py` in the library's source tree.

- `python/` the library's Python package (the files the service imports, and the rest of the package: nothing is cut out)
- `spec/` the language-neutral specification files the package reads
- `PACKAGE_MANIFEST.json` the SHA-256 of every file in this directory
- start: `PYTHONPATH=python python3 -m airs_zero_knowledge_privacy_recipes.reference_service.run_the_reference_service --data-directory DIR --public-base-url {PUBLIC_BASE_URL_OF_THE_SERVICE} --port {PORT_OF_THE_SERVICE_ON_THE_SERVER}`
- the system service: `../server-config/systemd/{FILE_NAME_OF_THE_SYSTEM_SERVICE}`; the nginx location: `../nginx/airs-zkpr.conf`
- needs Python 3.9 or newer and the `cryptography` package (nothing else: no compiled code of ours, no network at run time)
- the data directory holds the two signing seeds and the databases (owner only); it must NOT be below the site directory, because a deployment replaces everything there
"""


class ReferenceServicePackageBuildRefused(Exception):
  pass


def collect_the_package_files_to_copy(source_root: Path) -> List[Path]:
  """Relative paths (from the source root) of every .py file of the package and every .json file of spec/, sorted. Symbolic links are refused."""
  relative_paths: List[Path] = []
  for directory_name, pattern in (("python/" + PACKAGE_DIRECTORY_NAME, "*.py"), ("spec", "*.json")):
    base_directory = source_root / directory_name
    if not base_directory.is_dir():
      raise ReferenceServicePackageBuildRefused(f"the source tree has no directory {directory_name}")
    for file_path in sorted(base_directory.rglob(pattern)):
      if "__pycache__" in file_path.parts:
        continue
      if file_path.is_symlink():
        raise ReferenceServicePackageBuildRefused(f"refusing: {file_path.relative_to(source_root)} is a symbolic link")
      relative_paths.append(file_path.relative_to(source_root))
  return relative_paths


def read_the_library_version_text(source_root: Path) -> str:
  for line in (source_root / "python" / PACKAGE_DIRECTORY_NAME / "__init__.py").read_text(encoding="utf-8").splitlines():
    if line.startswith("__version__"):
      return line.split("=", 1)[1].strip().strip('"').strip("'")
  raise ReferenceServicePackageBuildRefused("the package's __init__.py has no __version__ line")


def build_the_files_of_the_reference_service_below(site_directory: Path, source_root: Path = PROJECT_ROOT) -> Dict[str, Any]:
  """Rebuilds airs-zkpr-service/ below `site_directory` and writes the three generated files; returns {"files": [relative paths written], "package_manifest": {path: sha256}, "library_version": text}."""
  site_directory = Path(site_directory)
  package_relative_paths = collect_the_package_files_to_copy(source_root)
  service_directory = site_directory / SERVICE_DIRECTORY_NAME_BELOW_THE_SITE
  if service_directory.exists():
    shutil.rmtree(service_directory)  # the directory is generated in full by this tool and by nothing else
  package_manifest: Dict[str, str] = {}
  for relative_path in package_relative_paths:
    destination_path = service_directory / relative_path
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_root / relative_path, destination_path)
    package_manifest[relative_path.as_posix()] = release_to_github_directory.compute_sha256_hex_of_file(destination_path)
  library_version_text = read_the_library_version_text(source_root)
  generated_text_by_relative_path = {
    f"{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}/README.md": TEXT_OF_THE_SERVICE_README,
    f"{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}/PACKAGE_MANIFEST.json": json.dumps({"library_version": library_version_text, "sha256_of_every_file": package_manifest}, indent=2, sort_keys=True) + "\n",
    "nginx/airs-zkpr.conf": TEXT_OF_THE_NGINX_LOCATION_FILE,
    f"server-config/systemd/{FILE_NAME_OF_THE_SYSTEM_SERVICE}": TEXT_OF_THE_SYSTEM_SERVICE_FILE,
    "public_html/airs-zkpr/index.html": TEXT_OF_THE_LANDING_PAGE}
  for relative_path_text, text in generated_text_by_relative_path.items():
    destination_path = site_directory / relative_path_text
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.write_text(text, encoding="utf-8")
  written_relative_paths = sorted([path.as_posix() for path in (Path(SERVICE_DIRECTORY_NAME_BELOW_THE_SITE) / relative for relative in package_relative_paths)] + list(generated_text_by_relative_path))
  secret_findings = release_to_github_directory.find_secrets_in_selected_files(site_directory, written_relative_paths)
  if secret_findings:
    shutil.rmtree(service_directory, ignore_errors=True)
    raise ReferenceServicePackageBuildRefused("refusing: a secret pattern was found (the matched text is not printed): " + ", ".join(f"{path} ({rule})" for path, rule in secret_findings))
  return {"files": written_relative_paths, "package_manifest": package_manifest, "library_version": library_version_text}


def main(command_line_arguments: Any = None) -> int:
  parser = argparse.ArgumentParser(description="Build the reference service's files for the rep-u-tation.com site repository.")
  parser.add_argument("--site-directory", default=str(PROJECT_ROOT.parent.parent / "websites" / "rep-u-tation.com"))
  arguments = parser.parse_args(command_line_arguments)
  site_directory = Path(arguments.site_directory)
  if not (site_directory / "deploy.sh").is_file() or not (site_directory / "public_html").is_dir():
    print(f"refusing: {site_directory} does not look like the site repository of rep-u-tation.com (no deploy.sh or no public_html/)", file=sys.stderr)
    return 2
  try:
    result = build_the_files_of_the_reference_service_below(site_directory)
  except ReferenceServicePackageBuildRefused as refusal:
    print(str(refusal), file=sys.stderr)
    return 4
  print(f"wrote {len(result['files'])} files below {site_directory} (library version {result['library_version']}); nothing was committed or pushed")
  return 0


if __name__ == "__main__":
  sys.exit(main())
