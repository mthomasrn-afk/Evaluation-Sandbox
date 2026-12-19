FROM ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get update -qq && apt-get install -y --no-install-recommends python3-venv git >/dev/null && rm -rf /var/lib/apt/lists/*
COPY deps/ /opt/deps/
RUN --network=none python3 -m venv /opt/copier && /opt/copier/bin/pip install --disable-pip-version-check --no-index --no-compile --only-binary=:all: --find-links=/opt/deps/wheelhouse --require-hashes -r /opt/deps/requirements-copier-linux.lock && /opt/copier/bin/pip check
COPY acquire.py worker.py inventory.json documents.json /opt/app/
ENTRYPOINT ["/opt/copier/bin/python","-B","/opt/app/worker.py"]
