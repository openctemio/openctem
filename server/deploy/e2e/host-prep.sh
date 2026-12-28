#!/usr/bin/env bash
# host-prep.sh: turn a fresh Ubuntu 24.04 container into a "host" the docs
# describe: Docker Engine with the Compose plugin from the Ubuntu archive,
# plus git, openssl, curl and sudo (the documented prerequisites), with its
# OWN Docker daemon. Runs inside the container (run.sh copies it in); never
# touches the outer Docker daemon, and no Docker socket is shared.
#
#   host-prep.sh                      prepare the host, classic image store
#   host-prep.sh store <classic|containerd>
#                                     start its daemon again on that image
#                                     store, with no image and no container
set -euo pipefail

# The classic image store (overlay2 on the anonymous volume run.sh gives
# /var/lib/docker) keeps only the unpacked layers, about half the disk of
# the containerd store, which also keeps every compressed layer.
start_docker() {
	local snapshotter=false driver='"storage-driver": "overlay2", '
	[ "$1" = classic ] || snapshotter=true driver=""
	mkdir -p /etc/docker
	printf '{%s"features": {"containerd-snapshotter": %s}}\n' "$driver" "$snapshotter" >/etc/docker/daemon.json
	nohup dockerd >/var/log/dockerd.log 2>&1 &
	for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
	docker info >/dev/null 2>&1 || { tail -n 30 /var/log/dockerd.log >&2; exit 1; }
	printf 'host-prep: %s ready, Docker %s, Compose %s, storage %s\n' "$(hostname)" \
		"$(docker version --format '{{.Server.Version}}')" "$(docker compose version --short)" \
		"$(docker info --format '{{.Driver}}')"
}
if [ "${1:-}" = store ]; then
	case "${2:-}" in classic | containerd) ;; *) echo "host-prep: store classic|containerd" >&2; exit 2 ;; esac
	# This throwaway host's own daemon: nothing of an earlier try is left.
	docker ps -aq | xargs -r docker rm -fv >/dev/null
	docker volume ls -q | xargs -r docker volume rm >/dev/null
	docker image ls -aq | sort -u | xargs -r docker image rm -f >/dev/null
	pid="$(cat /var/run/docker.pid)"
	kill "$pid"
	for _ in $(seq 30); do [ -d "/proc/$pid" ] || break; sleep 1; done
	start_docker "$2"
	exit 0
fi
export DEBIAN_FRONTEND=noninteractive

for i in 1 2 3; do
	apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends \
		docker.io docker-compose-v2 git openssl curl ca-certificates sudo iproute2 procps python3 \
		>/dev/null && break
	[ "$i" = 3 ] && { echo "host-prep: apt-get failed three times" >&2; exit 1; }
	sleep 10
done

# cgroup v2 inside a container: move every process out of the root group so
# the nested daemon may enable the controllers for its own containers.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
	mkdir -p /sys/fs/cgroup/init
	xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || :
	sed -e 's/ / +/g' -e 's/^/+/' </sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control || :
fi

apt-get clean
rm -rf /var/lib/apt/lists/*

start_docker classic
