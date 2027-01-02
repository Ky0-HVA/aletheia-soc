VECTOR_IMAGE_TAG := 0.58.0
VECTOR_ENV_INTERP := -e VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true

SHELL  := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

SHELLFLAGS_LIVE := $(strip \
  $(shell set -o 2>/dev/null | awk '$$1=="errexit"&&$$2=="on"{print 1}')$(filter oneshell,$(.FEATURES)))
SHELLFLAGS_GUARDED := up deploy-% teardown teardown-% verify-% hunt-% agent-stats refresh-images load-images sigma-% clickhouse-% case-replay next-steps bridge-% ai-apply rotate-%
ifeq (,$(SHELLFLAGS_LIVE))
  ifneq (,$(filter $(SHELLFLAGS_GUARDED),$(MAKECMDGOALS)))
    $(error GNU make $(MAKE_VERSION) ignores .SHELLFLAGS (3.82+ only), so \
      '$(filter $(SHELLFLAGS_GUARDED),$(MAKECMDGOALS))' would run its joined recipe lines without \
      -e -u -o pipefail: a failure mid-line is stepped over and the target still reports success. \
      Use GNU make 3.82+ (macOS: `brew install make`, then `gmake`); `make shellflags-status` \
      reports the state on any host. To override for one run: `make SHELLFLAGS_LIVE=1 <goal>` \
      — a command-line assignment; an exported environment variable does not override the `:=` \
      in this file unless you also pass make -e)
  endif
endif

export NS ?= aletheia
KUBE     ?= kubectl
export KUBECTL = $(KUBE)
K8S_DIR  := k8s
TEARDOWN_PATHS := $(addprefix $(K8S_DIR)/,$(shell cd $(K8S_DIR) 2>/dev/null && for d in [0-9]*/; do echo "$${d%/}"; done | grep -Ev '^0[0-2]-' | LC_ALL=C sort -r)) \
                  $(K8S_DIR)/02-streaming/redpanda/topic-init-job.yaml $(wildcard $(K8S_DIR)/01-storage/*.yaml)
TEARDOWN_GET   := $(foreach p,$(TEARDOWN_PATHS),-f $(p))
INFRA_DIR := infrastructure

AI_ROLLOUT_TIMEOUT ?= 1800s
rolled_out = { timeout $(2) bash -c 'until $(KUBE) -n $(NS) rollout status $(1) --timeout=60s >/dev/null 2>&1; do sleep 10; done' \
  && echo "  ✓ $(1)"; } || { $(KUBE) -n $(NS) rollout status $(1) --timeout=1s 2>&1 | head -1 || true; false; }
left_running = case "$$($(KUBE) -n $(NS) get $(1) -o jsonpath='{.spec.strategy.type}' 2>/dev/null || true)" in \
  (Recreate) echo "NO pod of it is serving: strategy Recreate keeps no older pod while the new one starts";; \
  (RollingUpdate) echo "its older pod keeps serving, on the image it started with, until the new one is Ready (strategy RollingUpdate)";; \
  (*) echo "what still serves is UNKNOWN: its strategy could not be read";; esac
PAIR_ROLLOUT_TIMEOUT ?= 540s
PAIR_ASK_GAP := 5
iris_mcp_store = $(KUBE) -n $(NS) exec deploy/iris-mcp -- env IRIS_TRANSPORT=mcp IRIS_MCP_URL=http://127.0.0.1:8080/mcp python -c 'from agents import iris_enrich as ie; s = ie.case_state_ready(); a = isinstance(s, dict) and "ready" in s; r = (s.get("reason") if a else s.get("error") if isinstance(s, dict) else None) or s; print("CASE_STATE %s reason=%s" % ("ready=%d" % (s["ready"] is True) if a else "unanswered", " ".join(str(r).split())))'
ask_fns = \
  pair_once() { p_e=$$(mktemp); p_r=0; v=$$("$$@" 2>"$$p_e") || p_r=$$?; err=$$(grep . "$$p_e" | tail -1 || true); rm -f "$$p_e"; return "$$p_r"; }; \
  pair_try() { p_t=$$1; shift; while :; do if pair_once "$$@"; then return 0; fi; p_t=$$((p_t - 1)); [ "$$p_t" -gt 0 ] || return 1; sleep $(PAIR_ASK_GAP); done; };
unexport pair_fresh
pair_fns = $(ask_fns) \
  p_c3="A bridge on another build than the one iris-mcp runs is refused or waits, and then no alert becomes a case and alerts wait in Kafka; only a bridge that is the newer of the two, on a build that does not wait for the build iris-mcp reports, goes on and has its decisions stored with no stamp"; \
  pair_unknown() { echo "  ✗ $$1 could NOT be asked ($$2): STOPPING on what is not known; nothing more is restarted. The last line kubectl or the pod gave: $${err:-none}. When kubectl answers: make bridge-resync (iris-mcp and a deployed bridge onto one build), then this recipe again. $${pair_after:-}"; exit 2; }; \
  pair_stop() { \
    if pair_once $(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o name && [ -z "$$v" ]; then \
      echo "  ✗ $$2: STOPPING. No bridge is deployed (deploy-hunts creates it, after iris-mcp), so no alert becomes a case yet. Fix what this line names, then run the deploy again. $${pair_after:-}"; \
    else echo "  ✗ $$2: STOPPING. $$3. Fix what this line names, then: make bridge-resync. $${pair_after:-}"; fi; \
    exit "$$1"; }; \
  pair_read() { if pair_try 2 $(KUBE) -n $(NS) exec "deploy/$$1" -- cat /app/CODE_SHA; then v=$$(printf '%s' "$$v" | tr -d '\r\n'); else v=""; fi; }; \
  pair_sha() { pair_read "$$1"; [ -n "$$v" ] || pair_unknown "the build deploy/$$1 runs" "read twice, $(PAIR_ASK_GAP)s apart"; }; \
  pair_br_sha() { pair_read cep-iris-bridge; [ -z "$$v" ] || return 0; p_be=$${err:-none}; \
    pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge -o jsonpath='{.status.readyReplicas}' \
      || pair_unknown "the ready replicas of deploy/cep-iris-bridge, whose build could not be read," "asked twice, $(PAIR_ASK_GAP)s apart"; \
    case "$$v" in (""|0) v="";; \
      (*) err=$$p_be; pair_unknown "the build deploy/cep-iris-bridge runs, on a bridge with $$v replica(s) Ready," "read twice, $(PAIR_ASK_GAP)s apart";; esac; }; \
  pair_ask() { store=""; p_k=0; while :; do p_k=$$((p_k + 1)); \
      pair_once $(iris_mcp_store) || true; \
      store=$$(printf '%s\n' "$$v" | grep '^CASE_STATE ready=[01] ' | tail -1 || true); \
      [ -z "$$store" ] || return 0; \
      [ -n "$$err" ] || err=$$(printf '%s\n' "$$v" | grep . | tail -1 || true); \
      [ "$$p_k" -lt 3 ] || pair_unknown "$$1" "asked 3 times, $(PAIR_ASK_GAP)s apart"; \
      sleep $(PAIR_ASK_GAP); done; }; \
  pair_im_rolled() { $(call rolled_out,deploy/iris-mcp,$(PAIR_ROLLOUT_TIMEOUT)) \
      || pair_stop 1 "deploy/iris-mcp did NOT roll out; $$($(call left_running,deploy/iris-mcp)). Read: kubectl -n $(NS) logs deploy/iris-mcp --tail=30 (NO_BUILD_STAMP there: the image carries no CODE_SHA, make build-agents load-images)" \
           "No alert becomes a case while this stands: the bridge waits for iris-mcp and alerts wait in Kafka"; }; \
  pair_refused() { case "$$store" in \
      (*"reason=unconfigured:"*) p_a="A credential iris-mcp reads at its start is not declared: declare it in $(K8S_DIR)/00-base/secrets.yaml, then make secrets";; \
      (*"reason=unreachable:"*) p_a="iris-mcp does not reach ClickHouse. Is it up: kubectl -n $(NS) get deploy clickhouse";; \
      (*"reason=code "*) p_a="ClickHouse answered and refused, in the words before this. A column or table it lacks: make deploy-search applies its init and reads every column back. A password it refuses: make secrets, then kubectl -n $(NS) rollout restart deploy/clickhouse";; \
      (*) p_a="Read what iris-mcp logged: kubectl -n $(NS) logs deploy/iris-mcp --tail=50";; \
    esac; \
    pair_stop 1 "iris-mcp was restarted, rolled out and does NOT take a stamped decision. It says: $$store. $$p_a" \
      "No alert becomes a case while this stands: the bridge pauses on a store that is not ready and alerts wait in Kafka"; }; \
  pair_im_first() { echo "  [order] iris-mcp rolls out before the bridge restarts"; \
    $(KUBE) -n $(NS) rollout restart deploy/iris-mcp >/dev/null \
      || pair_stop 1 "deploy/iris-mcp could NOT be restarted" "iris-mcp runs as it did before this step, and nothing after it was restarted"; \
    pair_im_rolled; pair_ask "whether iris-mcp, restarted and rolled out, takes a stamped decision"; \
    case "$$store" in ("CASE_STATE ready=1 "*) echo "  ✓ iris-mcp: $$store";; (*) pair_refused;; esac; }; \
  pair_br_rolled() { $(call rolled_out,deploy/cep-iris-bridge,$(PAIR_ROLLOUT_TIMEOUT)) \
      || pair_stop 1 "deploy/cep-iris-bridge did NOT roll out; $$($(call left_running,deploy/cep-iris-bridge)). Read: kubectl -n $(NS) logs deploy/cep-iris-bridge --tail=30" \
           "No alert becomes a case while no bridge pod consumes; alerts wait in Kafka"; }; \
  pair_proved() { \
    pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o jsonpath='{.spec.replicas}' \
      || pair_unknown "deploy/cep-iris-bridge and its replicas" "asked twice, $(PAIR_ASK_GAP)s apart"; \
    if [ "$$v" = 0 ]; then \
      [ "$${3:-}" != applied ] || pair_stop 1 "deploy/cep-iris-bridge is still scaled to 0 after its manifest was applied. Scale it up: kubectl -n $(NS) scale deploy/cep-iris-bridge --replicas=1" \
           "No alert becomes a case while the bridge has no pod; alerts wait in Kafka"; \
      echo "  ⚠ [order] no pair to prove: the bridge is scaled to 0 and takes no alert until it is scaled up (make bridge-resync brings it back, after iris-mcp)"; \
      return 0; fi; \
    pair_br_rolled; \
    pair_sha iris-mcp; p_im=$$v; pair_sha cep-iris-bridge; p_br=$$v; \
    if [ "$$p_im" != "$$p_br" ] && [ "$$1" = 1 ] && [ "$$2" = 0 ]; then \
      echo "  [order] the bridge's new pod runs build $$p_br and iris-mcp runs $$p_im: iris-mcp is not on the image this cluster holds, so it is restarted now"; \
      pair_im_first; pair_sha iris-mcp; p_im=$$v; pair_sha cep-iris-bridge; p_br=$$v; fi; \
    [ "$$p_im" = "$$p_br" ] || pair_stop 1 "iris-mcp runs build $$p_im and the bridge $$p_br after both were brought up: two builds are in service. When both pods started just now, the image changed between the two starts (an import still running: let it finish)" "$$p_c3"; \
    p_built=$$(cat .code-sha.built 2>/dev/null || true); p_note=""; \
    [ -z "$$p_built" ] || [ "$$p_im" = "$$p_built" ] || p_note=", which is NOT the build last built on this host ($$p_built): the image of that build is not what this cluster holds (make load-images), or the images were built elsewhere"; \
    echo "  ✓ [order] iris-mcp and the bridge run one build: $$p_im$$p_note"; }; \
  pair_run() { p_f=$(K8S_DIR)/08-hunt-engine/cep-iris-bridge-deployment.yaml; p_fresh=$${pair_fresh:-0}; \
    pair_im_rolled; pair_ask "whether iris-mcp takes a stamped decision"; \
    case "$$store" in \
      ("CASE_STATE ready=1 "*) echo "  ✓ iris-mcp: $$store";; \
      (*) [ "$$p_fresh" = 0 ] || pair_refused; \
          echo "  [order] iris-mcp answers not ready and this recipe has not restarted it: it is restarted once and asked again. It said: $$store"; \
          pair_im_first; p_fresh=1;; \
    esac; \
    pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o jsonpath='{.spec.replicas}' \
      || pair_unknown "deploy/cep-iris-bridge and its replicas" "asked twice, $(PAIR_ASK_GAP)s apart"; p_reps=$$v; \
    p_built=$$(cat .code-sha.built 2>/dev/null || true); pair_sha iris-mcp; p_im=$$v; p_br=""; p_be=""; \
    case "$$p_reps" in (""|0) ;; (*) pair_br_sha; p_br=$$v;; esac; \
    p_d=0; $(KUBE) diff -f "$$p_f" >/dev/null 2>&1 || p_d=$$?; \
    if [ "$$p_d" -eq 0 ] && [ -n "$$p_br" ] && [ "$$p_im" = "$$p_br" ]; then \
      pair_br_rolled; \
      p_note=""; [ -z "$$p_built" ] || [ "$$p_im" = "$$p_built" ] || p_note=" It is not the build last built on this host ($$p_built): nothing here restarts a pod onto that build"; \
      if [ "$$p_fresh" = 1 ]; then p_w="the bridge is not restarted"; else p_w="nothing restarts here"; fi; \
      echo "  [order] iris-mcp and the bridge run one build ($$p_im) and the bridge's manifest is unchanged: $$p_w.$$p_note"; \
      return 0; fi; \
    case "$$p_reps" in \
      ("") echo "  [order] no bridge is deployed: it is created now, after iris-mcp";; \
      (0) echo "  [order] the bridge is scaled to 0: its manifest is applied now, after iris-mcp, and brings it back";; \
      (*) if [ -n "$$p_br" ]; then echo "  [order] iris-mcp and the bridge come onto one build now, iris-mcp first: iris-mcp runs build $$p_im, the bridge $$p_br, kubectl diff of the bridge's manifest exits $$p_d. Until the bridge is Ready no alert becomes a case; alerts wait in Kafka"; \
          else echo "  [order] the bridge has no ready replica, so it runs no build to compare (kubectl said: $$p_be): after iris-mcp its manifest is applied, and it is restarted when that leaves its pod template as it was. Until the bridge is Ready no alert becomes a case; alerts wait in Kafka"; fi;; \
    esac; \
    if [ "$$p_fresh" = 0 ] && { [ -z "$$p_built" ] || [ "$$p_im" != "$$p_built" ]; }; then pair_im_first; p_fresh=1; pair_sha iris-mcp; p_im=$$v; fi; \
    if [ -n "$$p_built" ] && [ "$$p_im" != "$$p_built" ]; then \
      echo "  ⚠ [order] iris-mcp was restarted and runs build $$p_im, NOT the build last built on this host ($$p_built): the image of that build is not what this cluster holds (make load-images), or the images were built elsewhere"; fi; \
    p_was=""; if [ -n "$$p_reps" ]; then \
      pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge -o jsonpath='{.spec.template}' \
        || pair_unknown "the pod template of deploy/cep-iris-bridge" "read twice, $(PAIR_ASK_GAP)s apart"; p_was=$$v; fi; \
    $(KUBE) apply -f "$$p_f" || { \
      if [ -n "$$p_br" ] && [ "$$p_im" = "$$p_br" ]; then pair_stop 1 "the bridge's manifest was NOT applied" "iris-mcp and the bridge run one build ($$p_im) and go on working; the bridge's manifest of this tree is not in force"; fi; \
      pair_stop 1 "the bridge's manifest was NOT applied" "iris-mcp runs build $$p_im and the bridge $${p_br:-has no ready pod}. $$p_c3"; }; \
    if [ -z "$$p_reps" ]; then echo "  [order] the bridge is created after iris-mcp (build $$p_im). Its first rollout is not waited for here: the deploy's own checks wait for it"; return 0; fi; \
    pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge -o jsonpath='{.spec.template}' \
      || pair_unknown "the pod template of deploy/cep-iris-bridge, after its manifest was applied," "read twice, $(PAIR_ASK_GAP)s apart"; \
    p_rolled=0; \
    if [ "$$p_reps" = 0 ] || [ "$$p_was" != "$$v" ]; then p_rolled=1; \
    elif [ "$$p_im" != "$$p_br" ]; then \
      $(KUBE) -n $(NS) rollout restart deploy/cep-iris-bridge >/dev/null \
        || pair_stop 1 "deploy/cep-iris-bridge could NOT be restarted" "iris-mcp runs build $$p_im and the bridge $${p_br:-has no ready pod}. $$p_c3"; \
      p_rolled=1; fi; \
    pair_proved "$$p_rolled" "$$p_fresh" applied; };
iris_mcp_first = { $(pair_fns) pair_im_first; }
bridge_pair = { $(pair_fns) pair_run; }
collector_on_pair = if pair_once $(KUBE) -n $(NS) exec deploy/feedback-collector -- cat /app/CODE_SHA; then p_fc=$$(printf '%s' "$$v" | tr -d '\r\n'); else p_fc=""; fi; \
  if [ -z "$$p_fc" ]; then echo "  ⚠ [order] which build feedback-collector runs could not be read (kubectl said: $${err:-nothing}): if it is not on build $$p_im it opens no [TUNING] case until it is restarted onto it: kubectl -n $(NS) rollout restart deploy/feedback-collector"; \
  elif [ "$$p_fc" != "$$p_im" ]; then echo "  ⚠ [order] feedback-collector runs build $$p_fc, not the pair's $$p_im: it waits for iris-mcp's build and opens no [TUNING] case until it is restarted onto the image this cluster holds. This recipe does not restart it: kubectl -n $(NS) rollout restart deploy/feedback-collector"; fi
OLLAMA_WAIT ?= $(AI_ROLLOUT_TIMEOUT)
OLLAMA_STORE ?= /var/lib/aletheia
ifeq ($(shell test -r "$${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}" && echo readable),)
export KUBECONFIG := $(HOME)/.kube/config
endif
SITE_ENV ?= $(K8S_DIR)/00-base/site.env
site_env = SITE_ENV='$(SITE_ENV)' bash scripts/site-env.sh
AI_LAYOUT ?= $(shell $(site_env) AI_LAYOUT)
HOST_SIZE ?= $(shell $(site_env) HOST_SIZE)
sized = $(filter-out standard,$(HOST_SIZE))
sized_apply = python3 scripts/host_size.py '$(HOST_SIZE)' $(1) | $(KUBE) apply -f -
AI_LAYOUTS := $(notdir $(patsubst %/,%,$(wildcard $(K8S_DIR)/06-ai/layouts/*/)))
OLLAMA_LANES = $(or $(sort $(shell sed -nE 's/^  labels: \{ app: (ollama-[a-z0-9-]+), component: llm-[a-z0-9-]+[,} ].*$$/\1/p' \
  $(K8S_DIR)/06-ai/*.yaml $(K8S_DIR)/06-ai/layouts/$(AI_LAYOUT)/*.yaml 2>/dev/null)),$(error no Ollama lane found for AI_LAYOUT='$(AI_LAYOUT)' (from $(SITE_ENV), default in its .example) — it must name one of the layouts in $(K8S_DIR)/06-ai/layouts/: $(AI_LAYOUTS)))
ROOK_NS            := rook-ceph
ROOK_CHART_VERSION := 1.21.2
REDPANDA_CHART_VERSION := 26.2.6

help:
	@awk 'BEGIN{FS=":.*##"; printf "\n  \033[1mAletheia SOC v0.1\033[0m — run: make <target>\n"} \
	     /^##@/{printf "\n  \033[1;33m%s\033[0m\n", substr($$0,5); next} \
	     /^[a-zA-Z0-9_-]+:.*##/{printf "    \033[36m%-28s\033[0m %s\n",$$1,$$2}' $(MAKEFILE_LIST)

ALETHEIA_OPERATOR := $(shell logname 2>/dev/null || echo $${SUDO_USER:-$$USER})
SUDO_SCRIPT        := sudo -E ALETHEIA_OPERATOR=$(ALETHEIA_OPERATOR) SITE_ENV='$(abspath $(SITE_ENV))'
SETUP_HOST         := $(SUDO_SCRIPT) $(INFRA_DIR)/scripts/setup-host-net.sh

##@ Host & node

setup-host: ## Host bring-up: the distribution's packages, k3s, the GPU runtime, the Falco kernel driver and Ceph's OSD volume, plus the optional parts the site file turns on (HOST_K3S_MGMT, HOST_DNS_CACHE). `make up` runs it first. Exit 3 = reboot for a new NVIDIA driver, then run it again.
	$(SETUP_HOST)

fix-host-net: ## Recover networking after a NIC swap / IP change (re-assert K3S_MGMT_ADDR where HOST_K3S_MGMT=1, then restart k3s).
	$(SETUP_HOST) --fix-net

teardown-host-full: ## DESTRUCTIVE — undo every change setup-host made (incl. sysctl/modules drop-ins, the ollama hostPath model store, Ceph's OSD volume and /var/lib/rook). Previews live state + prompts (type hostname; FORCE=1 skips).
	sudo FORCE="$(FORCE)" OLLAMA_STORE="$(OLLAMA_STORE)" SITE_ENV='$(abspath $(SITE_ENV))' $(INFRA_DIR)/scripts/teardown-host-net.sh --full

refresh-kubeconfig: ## Refresh ~/.kube/config from the k3s host (/etc/rancher/k3s/k3s.yaml).
	@if [ ! -f /etc/rancher/k3s/k3s.yaml ]; then \
	  echo "[refresh-kubeconfig] /etc/rancher/k3s/k3s.yaml not found — is k3s running?"; \
	  exit 1; \
	fi
	@mkdir -p $${HOME}/.kube
	@if [ -f $${HOME}/.kube/config ] && [ ! -L $${HOME}/.kube/config ]; then \
	  cp -n $${HOME}/.kube/config $${HOME}/.kube/config.bak.$$(date +%F_%H%M%S) 2>/dev/null || true; \
	fi
	@sudo cat /etc/rancher/k3s/k3s.yaml > $${HOME}/.kube/config
	@chmod 600 $${HOME}/.kube/config
	@echo "[refresh-kubeconfig] ~/.kube/config refreshed from /etc/rancher/k3s/k3s.yaml"

SECRETS_YAML = $(K8S_DIR)/00-base/secrets.yaml
check_secrets_file = if [ -f $(SECRETS_YAML) ]; then \
	  python3 scripts/secrets-file.py check $(SECRETS_YAML) $(K8S_DIR); \
	elif ! $(KUBE) -n $(NS) get secret aletheia-credentials >/dev/null 2>&1; then \
	  echo "  ✗ no $(SECRETS_YAML) and no secret/aletheia-credentials in the cluster."; \
	  echo "    make secrets-fill builds it from the template, or provision the Secrets."; \
	  exit 2; \
	fi
check_declared_secrets = $(check_secrets_file) \
	&& { [ ! -f $(SECRETS_YAML) ] || KUBE="$(KUBE)" NS=$(NS) SECRETS_FILE=$(SECRETS_YAML) bash scripts/intake-tls.sh ca-guard; }

define deploy_preflight
echo "[preflight] what the layers refuse on, read before anything is applied"; \
 n=0; \
 ok() { if [ "$$(printf '%s\n' "$$2" | sed '/^[[:space:]]*$$/d' | wc -l)" -le 1 ]; then printf '  ✓ %s: %s\n' "$$1" "$$(printf '%s' "$$2" | sed 's/^[[:space:]]*//; s/^✓ //')"; \
        else printf '  ✓ %s\n' "$$1"; printf '%s\n' "$$2" | sed '/^[[:space:]]*$$/d; s/^[[:space:]]*/      /'; fi; }; \
 miss() { printf '  ✗ %s\n' "$$1"; printf '%s\n' "$$2" | sed '/^[[:space:]]*$$/d; s/^[[:space:]]*/      /'; printf '      fix: %s\n' "$$3"; n=$$((n + 1)); }; \
 out=$$($(site_env) --inherited 2>&1 >/dev/null) \
   && ok "site file $(SITE_ENV)" "readable, each key once" \
   || miss "site file $(SITE_ENV)" "$$out" "correct the line it names in $(SITE_ENV) (KEY=value, each key once)"; \
 names=$$($(site_env) INTAKE_TLS_NAMES 2>/dev/null) || names=""; \
 if [ -z "$$names" ]; then miss "INTAKE_TLS_NAMES" "the site file declares none: deploy-pipeline issues the intake's server certificate for these names and refuses without them" "add INTAKE_TLS_NAMES=<the DNS names and addresses customers connect to, comma-separated> to $(SITE_ENV)"; \
 else out=$$(bash scripts/intake-tls.sh names "$$names" 2>&1) && ok "INTAKE_TLS_NAMES" "$$out" \
   || miss "INTAKE_TLS_NAMES" "$$out" "write each name in $(SITE_ENV) as the line says"; fi; \
 plain=$$($(site_env) INTAKE_PLAIN_SYSLOG 2>/dev/null); case "$$plain" in 0|1) ok "INTAKE_PLAIN_SYSLOG" "$$plain" ;; \
   *) miss "INTAKE_PLAIN_SYSLOG" "'$$plain' is neither 1 (port 30514 open, syslog in clear) nor 0 (closed)" "write 1 or 0 in $(SITE_ENV)" ;; esac; \
 out=$$(python3 scripts/host_size.py '$(HOST_SIZE)' 2>&1) && ok "HOST_SIZE" "$$out" || miss "HOST_SIZE" "$$out" "write one of these in $(SITE_ENV)"; \
 $(if $(filter $(AI_LAYOUT),$(AI_LAYOUTS)),ok "AI_LAYOUT" "$(AI_LAYOUT): lanes $(OLLAMA_LANES)",miss "AI_LAYOUT" "'$(AI_LAYOUT)' names no directory of $(K8S_DIR)/06-ai/layouts/" "set AI_LAYOUT in $(SITE_ENV) to one of: $(AI_LAYOUTS)"); \
 for lane in $(if $(filter $(AI_LAYOUT),$(AI_LAYOUTS)),$(OLLAMA_LANES)); do \
   key=$$(printf '%s_GPU' "$$lane" | tr 'a-z-' 'A-Z_'); \
   gpu=$$($(site_env) "$$key" 2>&1) && $(ollama_gpu_ok) && ok "$$key" "$$gpu" \
     || miss "$$key" "$${gpu:-empty}: not all or a GPU UUID list, so $$lane would start on no card" "set $$key=all, or the comma-separated UUIDs nvidia-smi -L prints, in $(SITE_ENV)"; \
 done; \
 out=$$( $(call llm_backup_parse); if [ "$$lane" = none ]; then echo "not declared: Kira has no backup lane"; elif [ "$$lane" = address ]; then echo "$$host:$$port$${peer:+ (tailscale peer $$peer)}"; else echo "$$host (egress $$cidr)"; fi ) \
   && ok "LLM_BACKUP_URL" "$$out" \
   || miss "LLM_BACKUP_URL, LLM_BACKUP_EGRESS_CIDR" "$$out" "correct them in $(SITE_ENV) as the line says, or remove both (Kira then has no backup lane)"; \
 out=$$( $(check_secrets_file) 2>&1 ) \
   && ok "credentials ($(SECRETS_YAML))" "$$(printf '%s\n' "$$out" | grep '✓' || echo "no $(SECRETS_YAML): secret/aletheia-credentials is in the cluster, provisioned another way")" \
   || miss "credentials ($(SECRETS_YAML))" "$$out" "each line above names its own"; \
 if [ -f $(SECRETS_YAML) ]; then out=$$(python3 scripts/secrets-file.py key-pairs $(SECRETS_YAML) 2>&1) \
   && ok "content signing key ($(SECRETS_YAML))" "$$out" \
   || miss "content signing key ($(SECRETS_YAML))" "$$out" "make secrets-fill generates the seed and derives its public key; a line naming a python package names the command that installs it"; \
 elif $(KUBE) -n $(NS) get secret aletheia-content-verify-key >/dev/null 2>&1; then ok "content public key" "no $(SECRETS_YAML): secret/aletheia-content-verify-key is in the cluster, provisioned another way"; \
 else miss "content public key" "no $(SECRETS_YAML) and no secret/aletheia-content-verify-key in the cluster: no workload can verify a content signature, and whoever creates that Secret first chooses the key" "provision secret/aletheia-content-verify-key (ed25519-public, the 64 hexadecimal characters of the public key) the way your other Secrets are, and keep its seed in a file make content-activate is given as CONTENT_SECRETS=<path>; make secrets-fill and make secrets only when this deploy keeps its Secrets in secrets.yaml"; fi; \
 out=$$(python3 scripts/content-bundle.py legacy --kube "$(KUBE)" --ns $(NS) 2>/dev/null) || [ -n "$$out" ] \
   || out="  ⚠ content: whether configmap/aletheia-content of the build before the signed content is still in the cluster could NOT be read: kubectl -n $(NS) get configmap aletheia-content"; \
 [ -z "$$out" ] || printf '%s\n' "$$out"; \
 out=$$(KUBE="$(KUBE)" NS=$(NS) SECRETS_FILE=$(SECRETS_YAML) bash scripts/intake-tls.sh ca-ready 2>&1) \
   && ok "intake CA" "$$out" \
   || miss "intake CA" "$$out" "the lines above name it: a CA customers pin is restored, never replaced; with none anywhere, make intake-ca, then back up $(SECRETS_YAML) (make up creates it itself)"; \
 out=$$(python3 scripts/sigma-compile.py --check 2>&1 | tail -1) \
   && ok "Sigma rules of ours (sigma/rules)" "$$out" \
   || miss "Sigma rules of ours (sigma/rules)" "$$out" "make check-sigma-rules names each rule that does not compile: correct it"; \
 out=$$( { $(call sigma_rules_compile,$(SIGMA_DIR)/preflight-sigma-rules.json,$(SIGMA_DIR)/preflight-cluster-sigma-rules) ; } 2>&1 ) \
   && ok "Sigma rule set the deploy applies" "$$(printf '%s\n' "$$out" | grep -E 'first install|no source is new|accepted by' | sed 's/^\[sigma-rules-build\] //')" \
   || miss "Sigma rule set the deploy applies" "$$(printf '%s\n' "$$out" | grep -E 'REFUSED|✗|could not')" "your choice, never made for you: SIGMA_ACCEPT_RULES=<the count the line names> deploys this smaller set"; \
 if ! decl=$$(python3 scripts/secrets-file.py declared-tenants $(SECRETS_YAML) 2>&1); then \
   miss "tenants declared in $(SECRETS_YAML)" "$$decl" "correct the aletheia-tenant-customers document of $(SECRETS_YAML)"; \
 elif [ -n "$$decl" ]; then out=$$(printf '%s\n' "$$decl" | PYTHONPATH=python python3 -m tenant_registry.cli declared-check 2>&1) \
   && ok "tenants declared in $(SECRETS_YAML) (aletheia-tenant-customers)" "$$out" \
   || miss "tenants declared in $(SECRETS_YAML) (aletheia-tenant-customers)" "$$out" "correct or take out each key named in the aletheia-tenant-customers document of $(SECRETS_YAML)"; \
 else echo "  · no tenant declared in $(SECRETS_YAML) (no aletheia-tenant-customers document): the deploy registers none"; fi; \
 out=""; for c in helm docker openssl; do command -v "$$c" >/dev/null 2>&1 || out="$$out $$c"; done; \
 python3 -c 'import yaml' >/dev/null 2>&1 || out="$$out python3-PyYAML"; \
 if [ -z "$$out" ]; then ok "host tools" "helm, docker, openssl, python3 with PyYAML"; \
 else miss "host tools" "not on this host:$$out" "install each (helm and docker for the layers, openssl for the intake's certificate, PyYAML for secrets.yaml and the tenants' facts)"; fi; \
 out=$$( $(ceph_leftover_check) ) && ok "Ceph on this host" "$${out:-no Ceph store left by a deleted cluster}" \
   || miss "Ceph on this host" "$$out" "the line names the commands"; \
 if [ "$$n" -gt 0 ]; then echo "  ⏹ STOPPED in the preflight: $$n input(s) missing or refused, each above with its fix. Nothing was applied."; exit 2; fi; \
 echo "  ✓ preflight: every input the layers refuse on is set"
endef

.PHONY: deploy-preflight
deploy-preflight: ## Read-only: every input a layer of make up or make deploy-all refuses on (the site file's keys, secrets.yaml, the content signing key, the intake CA, the Sigma rule set, the tenants secrets.yaml declares, host tools, Ceph left by a deleted cluster), all at once; exit 2 naming each missing one with its fix. make up and make deploy-all run it before anything is applied.
	@$(deploy_preflight)

RUNTIME_OWNED     := aletheia.io/owner=runtime
OPERATOR_OWNED    := aletheia.io/owner=operator
NOT_RUNTIME_OWNED := aletheia.io/owner notin (runtime,operator)
seed_runtime_owned = rc=0; out=$$($(KUBE) create -f $(1) -l '$(RUNTIME_OWNED)' 2>&1) || rc=$$?; \
	printf '%s\n' "$$out" | awk '/\(AlreadyExists\)/ { sub(/.*: /, ""); sub(/ already exists$$/, ""); \
	  print $$0 " exists — kept, the cluster owns it"; next } NF'; \
	bad=$$(printf '%s\n' "$$out" | awk '!/\(AlreadyExists\)/ && !/ created$$/ && !/^Warning:/ && !/^time="[^"]*" level=warning / && NF'); \
	[ "$$rc" -eq 0 ] || [ -z "$$bad" ] || { echo "  ✗ seeding the runtime-owned objects in $(1) failed"; exit 1; }

namespaces:
	@sha=$$(git rev-parse --short HEAD 2>/dev/null) && \
	 [ -z "$$(git status --porcelain 2>/dev/null)" ] || sha="$$sha-dirty"; \
	 echo "[deploy] repo $${sha:-<not a git checkout>}  $$(git log -1 --format=%s 2>/dev/null | cut -c1-72)"
	@$(deploy_preflight)
	$(KUBE) apply -f $(K8S_DIR)/namespaces.yaml
	@if command -v dkms >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then \
	   if sudo -n true 2>/dev/null; then \
	     sudo bash scripts/falco-install-kmod-dkms.sh \
	       || echo "  ⚠ the Falco kmod could not be built — the DaemonSet below will start and see nothing. Output above says why."; \
	   else \
	     echo "  ⚠ no cached sudo — the Falco kmod was NOT ensured. Run: sudo make falco-driver"; \
	   fi; \
	 else \
	   echo "  ℹ dkms/docker absent — not the k3s node, so the Falco kmod is not ensured from here"; \
	 fi
	$(KUBE) apply -f $(K8S_DIR)/00-base/ -l '$(NOT_RUNTIME_OWNED)'
	@KUBE="$(KUBE)" NS=$(NS) python3 scripts/tenant-facts.py adopt
	@$(call seed_runtime_owned,$(K8S_DIR)/00-base/)
	@$(KUBE) -n $(NS) rollout status ds/falco --timeout=180s \
	  || echo "  ⚠ falco not Ready after 180s. The kmod was ensured above, so do NOT assume that is why — read the pod: make logs-falco · kubectl -n $(NS) describe ds/falco. Non-fatal."

##@ Secrets & TLS

secrets-fill: ## Build k8s/00-base/secrets.yaml to secrets.yaml.example, or bring yours to it: every value you declared is kept as it is, whatever its form; a value under data: that is not valid base64, or one YAML reads as a number or a boolean, is refused by name and nothing is written (exit 2); every key still absent, empty or a REPLACE_ placeholder gets a random compliant password, and the ones an external system issues (AWS) are listed for you to fill by hand. Values are never printed. DRY_RUN=1 writes nothing.
	@python3 scripts/secrets-file.py fill $(K8S_DIR)/00-base/secrets.yaml $(K8S_DIR) $(if $(filter 1,$(DRY_RUN)),--dry-run)

secrets: ## Apply your declared credentials (k8s/00-base/secrets.yaml — `make secrets-fill` builds it).
	@test -f $(K8S_DIR)/00-base/secrets.yaml || { \
	  echo "  ✗ no $(K8S_DIR)/00-base/secrets.yaml — make secrets-fill builds it from the template"; exit 2; }
	@$(check_declared_secrets)
	$(KUBE) apply -f $(K8S_DIR)/namespaces.yaml
	$(KUBE) apply -f $(K8S_DIR)/00-base/secrets.yaml -l '$(subst =,!=,$(OPERATOR_OWNED))'

rotate-clickhouse-secrets: ## SECURITY — rotate the 9 ClickHouse passwords (default + hunt reader/writer + auditor + outcome writer + state/decision writer + backup reader + recent-events writer) IN secrets.yaml, their owner, then apply them and restart CH (initdb ALTERs the users) + hunt-engine + vector-sink + feedback-collector + iris-mcp, after which the bridge follows iris-mcp onto one build (RESTARTS cep-iris-bridge when the two run different builds); CronJobs auto-pick-up. Needs FORCE=1.
	@test "$(FORCE)" = 1 || { \
	  echo "Rotates 9 LIVE ClickHouse passwords in $(K8S_DIR)/00-base/secrets.yaml + restarts ClickHouse. vector-sink waits"; \
	  echo "on it while Redpanda holds its rows, so no logs are lost; there is a brief agent-blind window, FP-ledger writes pause,"; \
	  echo "and the case state store answers nothing until ClickHouse and iris-mcp are back."; \
	  echo "The ledger and the rollup tables stay on the clickhouse-data PVC."; \
	  echo "Re-run to proceed:  make rotate-clickhouse-secrets FORCE=1"; exit 2; }
	@test -f $(K8S_DIR)/00-base/secrets.yaml || { \
	  echo "  ✗ no $(K8S_DIR)/00-base/secrets.yaml — these passwords are declared wherever your Secrets are"; \
	  echo "    provisioned (sealed-secrets / External Secrets). Rotate them there, then restart clickhouse, hunt-engine, vector-sink, feedback-collector, iris-mcp, then make bridge-resync."; exit 2; }
	@python3 scripts/secrets-file.py check $(K8S_DIR)/00-base/secrets.yaml $(K8S_DIR)
	@echo "[rotate-ch] writing fresh random passwords into secrets.yaml…"
	@python3 scripts/secrets-file.py rotate $(K8S_DIR)/00-base/secrets.yaml $(K8S_DIR) \
	  clickhouse-default-credentials.password,clickhouse-service-credentials.reader-password,clickhouse-service-credentials.writer-password,clickhouse-service-credentials.auditor-password,clickhouse-service-credentials.outcome-writer-password,clickhouse-service-credentials.state-writer-password,clickhouse-service-credentials.decision-writer-password,clickhouse-service-credentials.backup-reader-password,clickhouse-service-credentials.hot-writer-password
	@$(MAKE) --no-print-directory secrets || { \
	  echo "  ✗ secrets.yaml holds the NEW passwords and the cluster does not. Fix the apply, then: make secrets &&"; \
	  echo "    kubectl -n $(NS) rollout restart deploy/clickhouse deploy/hunt-engine deploy/vector-sink deploy/feedback-collector deploy/iris-mcp && make bridge-resync"; exit 1; }
	@echo "[rotate-ch] restarting ClickHouse — initdb ALTERs every user to the new password…"
	@$(KUBE) -n $(NS) rollout restart deploy/clickhouse
	@$(KUBE) -n $(NS) rollout status  deploy/clickhouse --timeout=300s
	@echo "[rotate-ch] restarting hunt-engine (long-running hunt_reader) and vector-sink (hot_writer) to pick up the new secret…"
	@$(KUBE) -n $(NS) rollout restart deploy/hunt-engine deploy/vector-sink
	@$(KUBE) -n $(NS) rollout status  deploy/hunt-engine --timeout=180s
	@echo "[rotate-ch] restarting feedback-collector (outcome_writer, the FP ledger)…"
	@$(KUBE) -n $(NS) rollout restart deploy/feedback-collector
	@$(KUBE) -n $(NS) rollout status  deploy/feedback-collector --timeout=180s
	@echo "[rotate-ch] restarting iris-mcp (state_writer + decision_writer, the case state store); the bridge follows it onto one build…"
	@pair_after="The rotation itself is done: secrets.yaml and the cluster hold the new passwords, and ClickHouse, hunt-engine, vector-sink and feedback-collector were restarted"; $(pair_fns) \
	 $(KUBE) -n $(NS) rollout restart deploy/iris-mcp \
	   || pair_stop 1 "deploy/iris-mcp could NOT be restarted" "iris-mcp still holds the old state_writer password, which ClickHouse now refuses: no alert becomes a case until it restarts"; \
	 pair_fresh=1; $(bridge_pair)
	@echo "  ✓ rotated. entity-graph-refresh (writer), ch-querylog-shipper (auditor) and backup-clickhouse (backup reader) CronJobs pick up the new secret on their next scheduled run."

tls-internal: ## S2.3 — generate self-signed CA + leaf cert for Redpanda and Iceberg REST internal TLS.
	$(KUBE) -n $(NS) get secret aletheia-internal-ca -o name >/dev/null 2>&1 || $(KUBE) -n $(NS) create secret generic aletheia-internal-ca >/dev/null
	$(KUBE) -n $(NS) get secret aletheia-internal-tls -o name >/dev/null 2>&1 || $(KUBE) -n $(NS) create secret generic aletheia-internal-tls >/dev/null
	$(KUBE) -n $(NS) get configmap aletheia-ca-bundle -o name >/dev/null 2>&1 || $(KUBE) -n $(NS) create configmap aletheia-ca-bundle >/dev/null
	-$(KUBE) -n $(NS) delete job tls-internal-cert-generator --ignore-not-found   # Job template is immutable → recreate (idempotent: skips if cert valid)
	$(KUBE) apply -f $(K8S_DIR)/00-base/jobs/tls-internal-cert-job.yaml
	$(KUBE) -n $(NS) wait --for=condition=complete --timeout=120s job/tls-internal-cert-generator

intake_tls_issue = KUBE="$(KUBE)" NS=$(NS) SITE_ENV='$(SITE_ENV)' bash scripts/intake-tls.sh issue-prepare \
	&& $(KUBE) apply -f $(K8S_DIR)/00-base/jobs/vector-intake-tls-issue-job.yaml >/dev/null \
	&& KUBE="$(KUBE)" NS=$(NS) bash scripts/intake-tls.sh issue-wait
intake-ca: ## Create the intake's customer-facing CA ONCE, into k8s/00-base/secrets.yaml (customers pin its certificate, so no deploy makes one); refused when your file, the cluster or a served leaf already has one. Then: back up secrets.yaml · make secrets · make deploy-pipeline (it issues the server certificate) · make -s intake-ca-cert > aletheia-intake-ca.crt.
	@KUBE="$(KUBE)" NS=$(NS) SECRETS_FILE=$(K8S_DIR)/00-base/secrets.yaml bash scripts/intake-tls.sh ca-create

intake-ca-restore: ## Copy the cluster's intake CA back into a secrets.yaml that holds none (the file was rebuilt or lost it), never printing it; refused when the file holds another CA or the served leaf names another. Back the file up afterwards.
	@KUBE="$(KUBE)" NS=$(NS) SECRETS_FILE=$(K8S_DIR)/00-base/secrets.yaml bash scripts/intake-tls.sh ca-restore

intake-ca-cert: ## Print the intake CA's certificate (public: what a customer pins) from the cluster on stdout; its subject, expiry and SHA-256 fingerprint on stderr. `make -s intake-ca-cert > aletheia-intake-ca.crt`.
	@KUBE="$(KUBE)" NS=$(NS) bash scripts/intake-tls.sh ca-cert

intake-tls-issue: ## RESTARTS vector-intake, one pod at a time (two replicas, none unavailable). Issue the intake's server certificate from its CA now (Job vector-intake-tls-issue; names from INTAKE_TLS_NAMES in the site file, refused when empty), then roll the intake onto it. The leaf lasts 90 days; deploy-pipeline issues or renews it itself when it has 30 or fewer left, and the daily intake-tls-check CronJob signals `sys` then.
	@$(intake_tls_issue)
	@KUBE="$(KUBE)" NS=$(NS) bash scripts/intake-tls.sh stamp
	@if $(KUBE) -n $(NS) get deploy/vector-intake -o name >/dev/null 2>&1; then \
	   $(call rolled_out,deploy/vector-intake,420s) \
	   || { echo "  ✗ vector-intake did not finish rolling onto the new leaf: the old replica still serves the old one. Its log:"; \
	        echo "      kubectl -n $(NS) logs -l app=vector-intake --tail=40 --prefix"; exit 1; }; \
	 fi

intake-tls-check: ## Read-only. The intake's server certificate: from its CA, naming INTAKE_TLS_NAMES, more than 30 days left, and the pods started on the leaf the Secret holds (exit 1 names the action); a warning when the CA has 365 or fewer days left.
	@KUBE="$(KUBE)" NS=$(NS) SITE_ENV='$(SITE_ENV)' bash scripts/intake-tls.sh check

##@ Deploy — per layer

define sts_rollout
	@rev=$$($(KUBE) -n $(NS) get sts/$(1) -o jsonpath='{.status.updateRevision}' 2>/dev/null || true); \
	$(KUBE) -n $(NS) get pod -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.labels.controller-revision-hash}{" "}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' 2>/dev/null \
	| while read name hash ready; do \
	    ord=$${name#$(1)-}; \
	    case "$$ord" in ''|*[!0-9]*) continue ;; esac; \
	    if [ -n "$$rev" ] && [ "$$hash" != "$$rev" ] && [ "$$ready" != "True" ]; then \
	      echo "  stale revision $$hash and not Ready — deleting $$name so the update can land"; \
	      $(KUBE) -n $(NS) delete pod $$name --wait=false; \
	    fi; \
	  done
	@# `rollout status` prints the SAME "timed out waiting for the condition" whether the pods exist
	@# and will not go Ready, or the controller never created one — and those have their causes in
	@# different places. With zero pods there is nothing to describe: the refusal is recorded on the
	@# CONTROLLER's events and NOWHERE else. `make up` timed out here on a missing ServiceAccount and
	@# the operator was handed a bare "error: timed out", four targets before the raw kubectl NotFound
	@# that finally named a pod. `get` FAILING and `get` returning an empty replica count are also
	@# different answers, and a bare `|| true` would turn the first into the second — an absent
	@# StatefulSet reported as "created zero pods" sends the reader to a controller that is not there.
	@$(KUBE) -n $(NS) rollout status sts/$(1) --timeout=$(2) && exit 0; \
	 echo ""; \
	 echo "  ✗ sts/$(1) did not roll out within $(2) — STOPPING THE DEPLOY."; \
	 if out=$$($(KUBE) -n $(NS) get sts/$(1) -o jsonpath='{.status.replicas}' 2>&1); then n=$$out; \
	 else case "$$out" in *NotFound*) n=ABSENT ;; *) n=UNREADABLE ;; esac; fi; \
	 if [ "$$n" = "ABSENT" ]; then \
	   echo "    sts/$(1) DOES NOT EXIST. Nothing was refused — the manifest that declares it was"; \
	   echo "    never applied, or it was deleted since. Check the apply chain for this layer."; \
	 elif [ "$$n" = "UNREADABLE" ]; then \
	   echo "    Its state COULD NOT BE READ, so nothing here can say why it did not roll out:"; \
	   echo "      $$out"; \
	 elif [ -z "$$n" ] || [ "$$n" = "0" ]; then \
	   echo "    It has created ZERO pods, so no pod holds the cause. Whatever refused the controller"; \
	   echo "    — a ServiceAccount it names that does not exist, a quota, an admission webhook — is"; \
	   echo "    recorded on its events and nowhere else. They are below; if none is listed, the"; \
	   echo "    refusal is not proven and the count of zero is all that was observed."; \
	 else \
	   echo "    $$n pod(s) exist and are not Ready — the cause is in the pod, not the controller:"; \
	   echo "      $(KUBE) -n $(NS) describe pod $(1)-0"; \
	   echo "      $(KUBE) -n $(NS) logs $(1)-0 --tail=40"; \
	 fi; \
	 echo "    ── events on sts/$(1) ──"; \
	 $(KUBE) -n $(NS) get events --field-selector involvedObject.kind=StatefulSet,involvedObject.name=$(1) \
	   --sort-by=.lastTimestamp --no-headers \
	   -o custom-columns=TYPE:.type,REASON:.reason,MESSAGE:.message 2>/dev/null \
	   | tail -5 | sed 's/^/      /' || true; \
	 exit 1
endef

define job_complete
	@echo "[deploy] waiting for job/$(1) (up to $(2)s)…"
	@n=0; why="did not finish within $(2)s"; \
	 while [ $$n -lt $(2) ]; do \
	   c=$$($(KUBE) -n $(NS) get job/$(1) -o jsonpath='{.status.conditions[?(@.type=="Complete")].status}' 2>/dev/null || true); \
	   f=$$($(KUBE) -n $(NS) get job/$(1) -o jsonpath='{.status.conditions[?(@.type=="Failed")].status}' 2>/dev/null || true); \
	   if [ "$$c" = "True" ]; then echo "  ✓ job/$(1) complete"; exit 0; fi; \
	   if [ "$$f" = "True" ]; then why="reported Failed"; break; fi; \
	   sleep 5; n=$$((n+5)); \
	 done; \
	 echo ""; \
	 echo "  ✗ job/$(1) $$why — STOPPING THE DEPLOY."; \
	 all=$$($(KUBE) -n $(NS) get pod -l job-name=$(1) --sort-by=.metadata.creationTimestamp -o name 2>/dev/null || true); \
	 pods=$$(printf '%s\n' "$$all" | sed '/^$$/d' | tail -1); \
	 failed=$$($(KUBE) -n $(NS) get pod -l job-name=$(1) --field-selector=status.phase=Failed \
	   --sort-by=.metadata.creationTimestamp -o name 2>/dev/null | tail -1 || true); \
	 if [ -n "$$failed" ] && [ "$$failed" != "$$pods" ]; then pods="$$failed $$pods"; fi; \
	 if [ -z "$$pods" ]; then \
	   echo "    The Job has NO POD. Its events:"; \
	   $(KUBE) -n $(NS) get events --field-selector involvedObject.kind=Job,involvedObject.name=$(1) \
	     --sort-by=.lastTimestamp -o custom-columns=TYPE:.type,REASON:.reason,MESSAGE:.message --no-headers 2>/dev/null \
	     | tail -8 | sed 's/^/      /' || true; \
	 else \
	   echo "    $$(printf '%s\n' "$$all" | sed '/^$$/d' | wc -l | tr -d ' ') attempt(s); the last to fail, then the last:"; \
	   for pod in $$pods; do \
	     echo "    ── $$pod ──"; \
	     $(KUBE) -n $(NS) get $$pod -o jsonpath='{"      phase="}{.status.phase}{"\n"}{range .status.initContainerStatuses[*]}{"      init  "}{.name}{": "}{.state.waiting.reason}{.state.terminated.reason}{.state.running.startedAt}{" ready="}{.ready}{"\n"}{end}{range .status.containerStatuses[*]}{"      main  "}{.name}{": "}{.state.waiting.reason}{.state.terminated.reason}{.state.running.startedAt}{" ready="}{.ready}{"\n"}{end}' 2>&1 || true; \
	     echo ""; \
	     names=$$($(KUBE) -n $(NS) get $$pod -o jsonpath='{range .spec.initContainers[*]}{.name}{" "}{end}{range .spec.containers[*]}{.name}{" "}{end}' 2>/dev/null || true); \
	     for ctr in $$names; do \
	       echo "      ── log: $$ctr ──"; \
	       $(KUBE) -n $(NS) logs $$pod -c $$ctr --tail=120 2>&1 | sed 's/^/        /' || true; \
	     done; \
	     echo "      ── Warning events ──"; \
	     $(KUBE) -n $(NS) get events --field-selector involvedObject.name=$${pod#pod/},type=Warning \
	       --sort-by=.lastTimestamp -o custom-columns=REASON:.reason,MESSAGE:.message --no-headers 2>/dev/null \
	       | tail -8 | sed 's/^/        /' || true; \
	   done; \
	 fi; \
	 exit 1
endef

define rook_ready
	@echo "[ceph] waiting for $(1) to be $(3) (up to $(4)s)…"
	@n=0; v=""; \
	 while [ $$n -lt $(4) ]; do \
	   v=$$($(KUBE) -n $(ROOK_NS) get $(1) -o jsonpath='$(2)' 2>/dev/null || true); \
	   if [ "$$v" = "$(3)" ]; then echo "  ✓ $(1) $(3)"; exit 0; fi; \
	   sleep 10; n=$$((n+10)); \
	 done; \
	 echo "  ✗ $(1) is '$$v' after $(4)s, not $(3) — STOPPING THE DEPLOY. Its status:"; \
	 $(KUBE) -n $(ROOK_NS) get $(1) -o jsonpath='{.status}' 2>&1 | head -c 4000 || true; echo; \
	 $(KUBE) -n $(ROOK_NS) get pods --no-headers 2>&1 | awk '$$3!="Running" && $$3!="Completed"{print "    "$$0}' || true; \
	 exit 1
endef

define ceph_health
	@n=0; h=""; \
	 echo "[ceph] waiting for HEALTH_OK (up to 600s)…"; \
	 while [ $$n -lt 600 ]; do \
	   h=$$($(KUBE) -n $(ROOK_NS) get cephcluster rook-ceph -o jsonpath='{.status.ceph.health}' 2>/dev/null || true); \
	   if [ "$$h" = HEALTH_OK ]; then echo "  ✓ Ceph HEALTH_OK"; exit 0; fi; \
	   sleep 10; n=$$((n+10)); \
	 done; \
	 echo "  ✗ Ceph is '$$h' after 600s, not HEALTH_OK — STOPPING THE DEPLOY. Its checks:"; \
	 $(KUBE) -n $(ROOK_NS) get cephcluster rook-ceph -o json 2>/dev/null \
	   | python3 -c 'import json,sys; s=json.loads(sys.stdin.read() or "{}"); d=((s.get("status") or {}).get("ceph") or {}).get("details") or {}; print("\n".join("    %s %s: %s" % (v.get("severity", ""), k, v.get("message", "")) for k, v in sorted(d.items())) or "    (the CephCluster status names no check)")' || true; \
	 exit 1
endef

deploy-storage: namespaces ## P1 — the object store (Ceph RGW: deploy-ceph, which stops unless Ceph is HEALTH_OK) + Iceberg REST catalog + its Postgres + the lake's tables (iceberg-init).
	@$(MAKE) --no-print-directory deploy-ceph
	-$(KUBE) -n $(NS) delete job iceberg-init --ignore-not-found   # Job immutable → recreate (idempotent: existing tables are evolved, never dropped)
	$(KUBE) apply -f $(K8S_DIR)/01-storage/
	$(KUBE) -n $(NS) rollout status deploy/iceberg-rest-catalog --timeout=300s
	$(call job_complete,iceberg-init,300)

ROOK_HOST_DIR := /var/lib/rook
define ceph_leftover_check
if [ -d $(ROOK_HOST_DIR)/$(ROOK_NS) ]; then \
   out=$$($(KUBE) -n $(ROOK_NS) get cephcluster rook-ceph -o name 2>&1) || case "$$out" in \
     (*NotFound*|*"doesn't have a resource type"*) \
       echo "  ✗ $(ROOK_HOST_DIR) holds a Ceph cluster this Kubernetes no longer has. Remove it and the OSD, then rerun:"; \
       echo "      make ceph-reset && sudo make setup-host && make deploy-ceph"; \
       exit 1 ;; \
     (*) echo "  ✗ cephcluster/rook-ceph could not be read: $$out"; exit 1 ;; \
   esac; \
 fi
endef

deploy-ceph: ## The object store: the Rook operator (Helm), one mon, mgr and OSD on LV aletheia-ceph/osd0, object store soc (RGW) and its users with secrets.yaml's keys, then the buckets and their policies, soc-vault with Object Lock. Stops unless Ceph is HEALTH_OK.
	@$(ceph_leftover_check)
	helm repo add rook-release https://charts.rook.io/release >/dev/null 2>&1 || true
	helm repo update rook-release
	helm upgrade --install rook-ceph rook-release/rook-ceph --version $(ROOK_CHART_VERSION) \
	    -n $(ROOK_NS) --create-namespace \
	    -f $(K8S_DIR)/01-storage/ceph/rook-values.yaml \
	    --wait --timeout 10m
	@# The users' keys are declared in secrets.yaml, in namespace $(NS); Rook reads them in its own. Copied on
	@for s in object-store-writer-credentials object-store-janitor-credentials object-store-reader-credentials object-store-admin-credentials; do \
	   $(KUBE) -n $(NS) get secret $$s -o name >/dev/null 2>&1 \
	     || { echo "  ✗ secret/$$s is not in namespace $(NS): make secrets-fill && make secrets"; exit 1; }; \
	   $(KUBE) -n $(NS) get secret $$s -o json \
	     | python3 -c 'import json,sys; s=json.load(sys.stdin); json.dump({"apiVersion": "v1", "kind": "Secret", "type": s.get("type", "Opaque"), "metadata": {"name": s["metadata"]["name"], "namespace": "$(ROOK_NS)"}, "data": s["data"]}, sys.stdout)' \
	     | $(KUBE) apply -f - >/dev/null; \
	   echo "  ✓ secret/$$s copied to $(ROOK_NS)"; \
	 done
	$(KUBE) apply -f $(K8S_DIR)/01-storage/ceph/cluster.yaml
	$(KUBE) apply -f $(K8S_DIR)/01-storage/ceph/object-store.yaml
	$(call rook_ready,cephcluster/rook-ceph,{.status.phase},Ready,1200)
	$(call ceph_health)
	$(call rook_ready,cephobjectstore/soc,{.status.phase},Ready,600)
	$(KUBE) -n $(ROOK_NS) rollout status deploy/rook-ceph-rgw-soc-a --timeout=300s
	$(call rook_ready,cephobjectstoreuser/soc-admin,{.status.phase},Ready,300)
	$(call rook_ready,cephobjectstoreuser/soc-writer,{.status.phase},Ready,300)
	$(call rook_ready,cephobjectstoreuser/soc-janitor,{.status.phase},Ready,300)
	$(call rook_ready,cephobjectstoreuser/soc-reader,{.status.phase},Ready,300)
	$(KUBE) apply -f $(K8S_DIR)/01-storage/00-object-store-configmap.yaml   # the endpoint ceph-bucket-init reads
	-$(KUBE) -n $(NS) delete job ceph-bucket-init --ignore-not-found   # Job immutable → recreate (idempotent: existing buckets are kept)
	$(KUBE) apply -f $(K8S_DIR)/01-storage/ceph/bucket-init.yaml
	$(call job_complete,ceph-bucket-init,300)

deploy-streaming: deploy-storage tls-internal ## P2 — Redpanda Helm + topic init.
	@echo "[redpanda] deriving secret/redpanda-users (superusers.txt) from aletheia-kafka-credentials"
	@U=$$($(KUBE) -n $(NS) get secret aletheia-kafka-credentials -o jsonpath='{.data.username}' | base64 -d); \
	 P=$$($(KUBE) -n $(NS) get secret aletheia-kafka-credentials -o jsonpath='{.data.password}' | base64 -d); \
	 T=$$(mktemp); printf '%s:%s:SCRAM-SHA-256\n' "$$U" "$$P" > "$$T"; \
	 $(KUBE) -n $(NS) create secret generic redpanda-users --from-file=superusers.txt="$$T" --dry-run=client -o yaml | $(KUBE) apply -f -; \
	 rm -f "$$T"
	@echo "[redpanda] ensuring secret/redpanda-bootstrap-user (stable password for superuser 'kubernetes-controller')"
	@if $(KUBE) -n $(NS) get secret redpanda-bootstrap-user >/dev/null 2>&1; then \
	   echo "  exists — keeping current password (MUST stay stable across reinstalls, else it drifts from the PVC-seeded SCRAM credential → 'wrong password')"; \
	 else \
	   $(KUBE) -n $(NS) create secret generic redpanda-bootstrap-user --from-literal=password="$$(openssl rand -hex 24)"; \
	   echo "  created (generated once; Makefile-owned so helm uninstall never regenerates it)"; \
	 fi
	helm repo add redpanda https://charts.redpanda.com >/dev/null 2>&1 || true
	helm repo update redpanda
	helm upgrade --install redpanda redpanda/redpanda --version $(REDPANDA_CHART_VERSION) \
	    -n $(NS) --create-namespace \
	    -f $(K8S_DIR)/02-streaming/redpanda/values.yaml \
	    --wait --timeout 10m
	@U=$$($(KUBE) -n $(NS) get secret aletheia-kafka-credentials -o jsonpath='{.data.username}' | base64 -d); \
	 echo "[redpanda] reconciling the SCRAM password for '$$U' with aletheia-kafka-credentials"; \
	 if { $(KUBE) -n $(NS) get secret redpanda-bootstrap-user -o jsonpath='{.data.password}' | base64 -d; echo; \
	      $(KUBE) -n $(NS) get secret aletheia-kafka-credentials -o jsonpath='{.data.password}' | base64 -d; } \
	    | $(KUBE) -n $(NS) exec -i redpanda-0 -c redpanda -- bash -c 'IFS= read -r BP; PW=$$(cat); U="'"$$U"'"; \
	        auth() { printf "user = \"kubernetes-controller:%s\"\n" "$$(printf %s "$$BP" | sed -e "s/[\\\\\"]/\\\\&/g")"; }; \
	        body() { printf "{\"username\":\"%s\",\"password\":\"%s\",\"algorithm\":\"SCRAM-SHA-256\"}" "$$U" "$$PW"; }; \
	        A=https://localhost:9644/v1/security/users; \
	        body | curl -sS -k -K <(auth) -o /dev/null -X POST "$$A" -H "Content-Type: application/json" --data-binary @- || true; \
	        code=$$(body | curl -sS -k -K <(auth) -o /dev/null -w "%{http_code}" -X PUT "$$A/$$U" \
	                  -H "Content-Type: application/json" --data-binary @-); \
	        [ "$$code" = 200 ]'; then \
	   echo "  ok — broker SCRAM now matches the Secret"; \
	 else \
	   echo "  ⚠ could not reconcile — every client will fail SASL until it is; check redpanda-0"; \
	 fi
	-$(KUBE) -n $(NS) delete job redpanda-topic-init --ignore-not-found   # Job immutable → recreate (idempotent: `rpk topic create` skips existing)
	$(KUBE) apply -f $(K8S_DIR)/02-streaming/redpanda/topic-init-job.yaml
	$(call job_complete,redpanda-topic-init,300)

deploy-pipeline: deploy-streaming ## P3 — Vector Intake (customer listeners) + Vector Gateway (normalizer) + Vector Sink (the recent-events table's writer; it waits in Init for ClickHouse, which P4 brings) + the node collector (k3s audit log + agent pod stdout).
	@v=$$($(site_env) INTAKE_PLAIN_SYSLOG) || exit 1; case "$$v" in 0|1) ;; \
	   *) echo "  ✗ INTAKE_PLAIN_SYSLOG in $(SITE_ENV) is '$$v': write 1 (open port 30514) or 0 (closed)"; exit 1 ;; esac
	$(MAKE) vector-validate
	@rc=0; KUBE="$(KUBE)" NS=$(NS) SITE_ENV='$(SITE_ENV)' bash scripts/intake-tls.sh ensure || rc=$$?; \
	 if [ "$$rc" -eq 1 ]; then \
	   { $(intake_tls_issue) && KUBE="$(KUBE)" NS=$(NS) SITE_ENV='$(SITE_ENV)' bash scripts/intake-tls.sh check-leaf; } && rc=0; \
	 fi; \
	 [ "$$rc" -eq 0 ] || { echo "  ✗ STOPPING before the pipeline is applied: the intake's server certificate is not ready (above)"; exit 1; }
	$(KUBE) apply --server-side --force-conflicts -f $(K8S_DIR)/03-pipeline/
	@case "$$($(site_env) INTAKE_PLAIN_SYSLOG)" in \
	   1) $(KUBE) apply --server-side --force-conflicts -f $(K8S_DIR)/03-pipeline/optional/vector-intake-syslog-plain.yaml \
	        && echo "  ⚠ port 30514 takes syslog in clear, the source's key included (INTAKE_PLAIN_SYSLOG=1)" ;; \
	   0) $(KUBE) -n $(NS) delete svc vector-intake-syslog-plain --ignore-not-found ;; *) exit 1 ;; esac
	@for w in deploy/vector-intake deploy/vector-gateway deploy/vector-sink ds/vector-agent; do \
	  cm=$$($(KUBE) -n $(NS) get cm $${w#*/}-config -o jsonpath='{.data}' 2>/dev/null | python3 -c 'import sys,hashlib; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])'); \
	  [ -n "$$cm" ] || continue; \
	  cur=$$($(KUBE) -n $(NS) get $$w -o jsonpath='{.spec.template.metadata.annotations.aletheia/config-sha}' 2>/dev/null); \
	  [ "$$cm" = "$$cur" ] && continue; \
	  echo "  config changed ($$w) — rolling the pod so it takes effect"; \
	  $(KUBE) -n $(NS) patch $$w --type merge \
	    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"aletheia/config-sha\":\"$$cm\"}}}}}"; \
	done
	@KUBE="$(KUBE)" NS=$(NS) bash scripts/intake-tls.sh stamp
	@$(call rolled_out,deploy/vector-intake,420s) \
	  || { echo "  ✗ vector-intake is NOT Ready: STOPPING. No customer listener is up. Its log:"; \
	       echo "      kubectl -n $(NS) logs -l app=vector-intake --tail=40 --prefix"; exit 1; }
	@$(call rolled_out,deploy/vector-gateway,180s) \
	  || { echo "  ✗ vector-gateway is NOT Ready: STOPPING. Nothing is normalized. Its log:"; \
	       echo "      kubectl -n $(NS) logs -l app=vector-gateway --tail=40 --prefix"; exit 1; }
	@$(KUBE) -n $(NS) rollout status ds/vector-agent --timeout=180s \
	  || { echo ""; \
	       echo "  ✗ vector-agent is NOT Ready — STOPPING. The k3s audit trail, Falco's events and agent pod logs"; \
	       echo "    are NOT reaching the SIEM, so K8S_PRIVESC_CHAIN, kube_rbac_drift and the three"; \
	       echo "    ai_agent_* hunts have no source. Its log, while the pod is still here:"; \
	       $(KUBE) -n $(NS) logs -l app=vector-agent --tail=40 --prefix 2>&1 | sed 's/^/      /' || true; \
	       echo "    Also:  make logs-collector"; \
	       exit 1; }
	@echo "[collector] tailing the apiserver audit log + agent pod stdout + Falco's events → tenant=sys"
	@found=""; for f in /var/log/k3s/audit.log /var/log/kubernetes/audit.log; do \
	   [ -f "$$f" ] && found="$$found $$f"; done; \
	 if [ -n "$$found" ]; then echo "  audit log(s) present:$$found"; \
	 else echo "  ⚠ no apiserver audit log at /var/log/k3s/audit.log or /var/log/kubernetes/audit.log"; \
	      echo "    — k3s was installed without apiserver auditing. Run: sudo make k3s-enable-audit"; \
	      echo "    (K8S_PRIVESC_CHAIN / kube_rbac_drift see nothing real until then)"; fi

ch_init_columns = 'import sys, json, re; d = json.load(sys.stdin).get("data") or {}; print("\n".join(sorted({".".join(m) for t in d.values() for m in re.findall(r"(?im)^\s*ALTER\s+TABLE\s+(\w+)\.(\w+)\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+(\w+)", t)})))'

deploy-search: deploy-pipeline ## P4 — ClickHouse (log search over the lake and the recent-events table).
	$(if $(sized),$(call sized_apply,$(K8S_DIR)/04b-clickhouse),$(KUBE) apply -f $(K8S_DIR)/04b-clickhouse/ )
	@h=$$($(KUBE) -n $(NS) get configmap clickhouse-init-sql -o json \
	      | python3 -c 'import sys, json, hashlib; print(hashlib.sha256(json.dumps(json.load(sys.stdin).get("data") or {}, sort_keys=True).encode()).hexdigest()[:16])' 2>/dev/null) \
	   || { echo "  ✗ configmap/clickhouse-init-sql could not be read — whether the running server has its schema is unknown"; exit 2; }; \
	 was=$$($(KUBE) -n $(NS) get deploy clickhouse -o jsonpath='{.spec.template.metadata.annotations.init-sql-sha}' 2>/dev/null || true); \
	 if [ "$$h" != "$$was" ]; then \
	   echo "[clickhouse] init scripts changed ($${was:-not recorded} → $$h): restarting so they run against the live store"; \
	   $(KUBE) -n $(NS) patch deploy clickhouse --type merge \
	     -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"init-sql-sha\":\"$$h\"}}}}}" >/dev/null || exit 1; \
	   $(KUBE) -n $(NS) rollout status deploy/clickhouse --timeout=600s || exit 1; \
	 fi
	@$(KUBE) -n $(NS) rollout status deploy/clickhouse --timeout=180s >/dev/null 2>&1 || true; \
	 want=$$($(KUBE) -n $(NS) get configmap clickhouse-init-sql -o json 2>/dev/null | python3 -c $(ch_init_columns) 2>/dev/null) \
	   || { echo "  ✗ configmap/clickhouse-init-sql could not be read: whether the store has the columns its init adds is unknown. See why: kubectl -n $(NS) get configmap clickhouse-init-sql"; exit 2; }; \
	 [ -n "$$want" ] || { echo "  ✗ no ADD COLUMN IF NOT EXISTS was read from configmap/clickhouse-init-sql: the column check has no subject"; exit 2; }; \
	 tables=$$(printf '%s\n' "$$want" | cut -d. -f1,2 | sort -u | sed "s/\(.*\)\.\(.*\)/('\1','\2')/" | paste -sd, -); \
	 have=$$($(KUBE) -n $(NS) exec deploy/clickhouse -- clickhouse-client -q "SELECT concat(database, '.', table, '.', name) FROM system.columns WHERE (database, table) IN ($$tables)") \
	   || { echo "  ✗ ClickHouse could not be asked for its columns: whether its init took is unknown"; exit 2; }; \
	 missing=$$(printf '%s\n' "$$want" | grep -vxF -- "$$have" | paste -sd' ' - || true); \
	 if [ -n "$$missing" ]; then \
	   own=""; \
	   case " $$missing" in (*" soc_state."*) own="$$own Columns under soc_state belong to the case state store, which iris-mcp writes: a build that writes a missing one answers CASE_STATE ready=0 or cannot write that row, and opens no case.";; esac; \
	   case " $$missing" in (*" soc."*) own="$$own Columns under soc belong to the lake's local tables (the FP ledger soc.case_outcomes, the hunts' rollups), which feedback-collector, hunt-engine and the CronJobs write.";; esac; \
	   echo "  ✗ ClickHouse is Ready and its init did NOT add: $$missing: STOPPING before any layer that writes them is applied.$$own This deploy has not replaced iris-mcp or the bridge. The store may already hold the decision-stamp columns while the running iris-mcp predates them: until a deploy replaces that iris-mcp it cannot write the outcome of an alert that ends without a case, so do not leave this standing. Read: kubectl -n $(NS) logs deploy/clickhouse | grep FATAL · then: kubectl -n $(NS) rollout restart deploy/clickhouse && make deploy-all"; \
	   exit 1; \
	 fi; \
	 echo "  ✓ ClickHouse holds the $$(printf '%s\n' "$$want" | grep -c .) column(s) its init adds"
	$(call ch_agent_reader_reconcile)

define ch_agent_reader_reconcile
@$(KUBE) -n $(NS) rollout status deploy/clickhouse --timeout=180s >/dev/null 2>&1 || true; \
 TENANTS=$$($(KUBE) -n $(NS) get deploy clickhouse -o go-template='{{range .spec.template.spec.containers}}{{range .env}}{{with .valueFrom}}{{with .secretKeyRef}}{{if eq .name "clickhouse-agent-reader-credentials"}}{{.key}}{{"\n"}}{{end}}{{end}}{{end}}{{end}}{{end}}' 2>/dev/null | sed -n 's/-password$$//p'); \
 if [ -z "$$TENANTS" ]; then \
   echo "  ✗ deploy/clickhouse reads no key of clickhouse-agent-reader-credentials (or could not be read): it holds no <tenant>-password key — no tenant can read the lake,"; \
   echo "    and every agent lake read will be code 516."; \
   echo "    Recover:  make secrets-fill && make secrets && make clickhouse-resync-agent-reader"; \
   exit 1; \
 fi; \
 for T in $$TENANTS; do \
   PW=$$($(KUBE) -n $(NS) get secret clickhouse-agent-reader-credentials -o go-template="{{index .data \"$$T-password\"}}" 2>/dev/null | base64 -d 2>/dev/null); \
   if [ -z "$$PW" ] || [ "$${PW#REPLACE_}" != "$$PW" ]; then \
     echo "  ✗ $$T-password is empty or still the template placeholder — agent_reader_$$T NOT reconciled."; \
     echo "    Recover:  make secrets-fill && make secrets && make clickhouse-resync-agent-reader"; \
     exit 1; \
   fi; \
 done; \
 { for T in $$TENANTS; do \
     PW=$$($(KUBE) -n $(NS) get secret clickhouse-agent-reader-credentials -o go-template="{{index .data \"$$T-password\"}}" 2>/dev/null | base64 -d 2>/dev/null); \
     printf 'export CH_AGENT_READER_PASSWORD_%s=%s\n' "$$(printf '%s' "$$T" | tr a-z A-Z)" "$$PW"; \
   done; \
   printf 'S=$$(ls /docker-entrypoint-initdb.d/*-agent-reader.sh 2>/dev/null | head -1)\n[ -n "$$S" ] || { echo "no *-agent-reader.sh in the pod — the ConfigMap has not reached it yet"; exit 1; }\n. "$$S"\n'; \
 } | $(KUBE) -n $(NS) exec -i deploy/clickhouse -- bash -s 2>&1 | sed 's/^/  /'; \
 for T in $$TENANTS; do \
   $(KUBE) -n $(NS) exec deploy/clickhouse -- clickhouse-client -q "SELECT name FROM system.users WHERE name = 'agent_reader_$$T'" 2>/dev/null | grep -q "agent_reader_$$T" \
     || { echo "  ✗ agent_reader_$$T still ABSENT after the reconcile — tenant $$T cannot read the lake,"; \
          echo "    and its lake reads will be code 516. This platform has already spent 21 hours"; \
          echo "    in exactly this state with every pod reading Ready."; \
          echo "    Repair without a redeploy:  make clickhouse-resync-agent-reader"; \
          exit 1; }; \
 done; \
 echo "  ✅ lake readers reconciled from the Secret, one account per tenant:" $$TENANTS
$(call ch_agent_reader_consumer)
endef

define ch_agent_reader_consumer
@if ! $(KUBE) -n $(NS) get deploy soc-data-mcp >/dev/null 2>&1; then \
   echo "  — soc-data-mcp is not deployed yet (it lands at P6); its credential is checked there"; \
 else \
   got=$$($(call ch_probe_mcp)); \
   case "$$got" in \
   ok*) echo "  ✅ soc-data-mcp reads ClickHouse with the reconciled credential" ;; \
   auth*) echo "  soc-data-mcp holds the OLD password (a running pod never re-reads a secretKeyRef) — restarting"; \
     $(KUBE) -n $(NS) rollout restart deploy/soc-data-mcp >/dev/null 2>&1 || true; \
     $(KUBE) -n $(NS) rollout status deploy/soc-data-mcp --timeout=180s >/dev/null 2>&1 || true; \
     got=$$($(call ch_probe_mcp)); \
     case "$$got" in \
     ok*) echo "  ✅ soc-data-mcp reads ClickHouse after the restart" ;; \
     *) echo "  ⚠ soc-data-mcp STILL cannot read ClickHouse — the agents are blind to it: $$got" ;; \
     esac ;; \
   *) echo "  ⚠ soc-data-mcp's ClickHouse probe failed, and not on its password, so it is not restarted: $$got" ;; \
   esac; \
 fi
endef

define ch_probe_mcp
$(KUBE) -n $(NS) exec deploy/soc-data-mcp -- python3 -c "import re;from agents.tools.query_clickhouse import query_clickhouse as q;r=q.func(sql='SELECT count() AS n FROM {identities}', tenant_id='lab');e=str(r.get('error') or '');print('ok' if 'rows' in r else ('auth ' if re.search(r'Code: 516|AUTHENTICATION_FAILED', e) else 'other ') + e[:300])" 2>&1 | tail -1
endef

clickhouse-resync-agent-reader: ## Re-assert the per-tenant ClickHouse lake readers (`agent_reader_<tenant>`) from the Secret (fixes the agents' code 516 without a redeploy). Runs the same script the pod runs at init.
	$(call ch_agent_reader_reconcile)

deploy-flink: deploy-search sigma-rules-cm ## P5 — Flink JM/TM (single aletheia ns). Run `build-flink-jobs` first.
	$(KUBE) apply -f $(K8S_DIR)/05-flink/flink-ha-rbac.yaml
	$(KUBE) apply -f $(K8S_DIR)/05-flink/flink-jobmanager-statefulset.yaml
	$(if $(sized),$(call sized_apply,$(K8S_DIR)/05-flink/flink-taskmanager-statefulset.yaml),$(KUBE) apply -f $(K8S_DIR)/05-flink/flink-taskmanager-statefulset.yaml )
	$(KUBE) apply -f $(K8S_DIR)/05-flink/flink-service.yaml
	$(call sts_rollout,flink-jobmanager,180s)
	$(call sts_rollout,flink-taskmanager,180s)

build-flink-jobs: ## Build the shaded Flink jobs jar with the host's Maven on Java 17 or later, else in the Maven container image (run as your normal user — do NOT `sudo make`).
	@if [ -d flink-jobs/target ] && [ -n "$$(find flink-jobs/target ! -uid $$(id -u) -print -quit 2>/dev/null)" ]; then \
	  echo "⚠  flink-jobs/target has files not owned by uid $$(id -u) (a prior root/sudo build) — clearing with sudo…"; \
	  sudo rm -rf flink-jobs/target; \
	fi
	bash scripts/flink-jar.sh
	@echo "[build-flink-jobs] built $$(ls -la flink-jobs/target/aletheia-flink-jobs.jar 2>/dev/null | awk '{print $$5, $$6, $$7, $$8}')"

require-flink-jm:
	@if out=$$($(KUBE) -n $(NS) get pod flink-jobmanager-0 -o jsonpath='R={.status.containerStatuses[?(@.name=="jobmanager")].ready} P={.status.phase} W={.status.containerStatuses[?(@.name=="jobmanager")].state.waiting.reason}' 2>&1); then \
	   case "$$out" in *"R=true"*) exit 0 ;; esac; \
	   echo "  ✗ flink-jobmanager-0 exists but its jobmanager container is NOT ready — $$out"; \
	   echo "    The jar is copied over an exec stream, which needs a RUNNING container; without one"; \
	   echo "    kubectl reports 'container not found', which names the stream and not the cause."; \
	   echo "    The cause is in its log, and nowhere else:"; \
	   echo "      $(KUBE) -n $(NS) logs flink-jobmanager-0 --tail=60"; \
	 else \
	   case "$$out" in \
	     *NotFound*) echo "  ✗ flink-jobmanager-0 does not exist — there is nothing to copy the jar into."; \
	                 echo "    This target submits to a running JobManager; it does not create one:"; \
	                 echo "      make deploy-flink" ;; \
	     *)          echo "  ✗ flink-jobmanager-0 could not be read, so this target will not guess:"; \
	                 echo "      $$out" ;; \
	   esac; \
	 fi; \
	 exit 1

deploy-flink-jobs: require-flink-jm sigma-rules-build build-flink-jobs sigma-rules-cm ## Copy jar into Flink PVC + submit jobs.
	$(KUBE) -n $(NS) cp --retries=5 flink-jobs/target/aletheia-flink-jobs.jar \
	    flink-jobmanager-0:/jobs/aletheia-flink-jobs.jar
	@echo "[cep] generating the cep-rules ConfigMap from the ONE source of truth"
	$(KUBE) -n $(NS) create configmap cep-rules \
	  --from-file=cep-rules.yaml=flink-jobs/src/main/resources/cep-rules.yaml \
	  --dry-run=client -o yaml | $(KUBE) apply -f -
	-$(KUBE) -n $(NS) delete job flink-job-submitter --ignore-not-found   # Job spec.template immutable → recreate
	$(KUBE) apply -f $(K8S_DIR)/05-flink/flink-jobs-configmap.yaml
	$(call job_complete,flink-job-submitter,3600)

SIGMA_DIR ?= .aletheia-sigma
SIGMA_MAX_SHRINK_PCT ?= 50
SIGMA_ACCEPT_RULES ?=

.PHONY: sigma-compile sigma-rules-build sigma-rules-cm check-sigma-rules
define sigma_rules_compile
mkdir -p $(SIGMA_DIR); \
 base="$(2)"; \
	 if err=$$($(KUBE) -n $(NS) get configmap sigma-rules -o jsonpath='{.data.sigma-rules\.json}{.binaryData.sigma-rules\.json}' 2>&1 >"$$base"); then :; \
	 else \
	   rm -f "$$base"; \
	   case "$$err" in \
	     (*"(NotFound)"*) base=""; echo "[sigma-rules-build] the cluster has no ConfigMap sigma-rules: first install, nothing to compare with" ;; \
	     (*) echo "  ✗ ConfigMap sigma-rules could not be read, so no rule set is compiled or applied (a failed read is not an absent rule set):"; \
	        echo "      $$err"; exit 1 ;; \
	   esac; \
	 fi; \
	 python3 scripts/sigma-compile.py --rules sigma/rules --out "$(1)" \
	   --max-shrink-pct "$(SIGMA_MAX_SHRINK_PCT)" $(if $(strip $(SIGMA_ACCEPT_RULES)),--accept-rules "$(strip $(SIGMA_ACCEPT_RULES))") \
	   $${base:+--baseline "$$base"}
endef
sigma-compile: ## Offline: compile sigma/rules (and sigma/community when present) into the Flink matcher's file SIGMA_DIR/sigma-rules.json. Prints compiled N and skipped M by reason. Reads no cluster and applies nothing.
	@mkdir -p $(SIGMA_DIR)
	python3 scripts/sigma-compile.py --rules sigma/rules --out "$(SIGMA_DIR)/sigma-rules.json"

sigma-rules-build: check-sigma-rules ## Compile the rule set a deploy would apply and compare it with the one the cluster runs; applies nothing. Reads ConfigMap sigma-rules into SIGMA_DIR/cluster-sigma-rules, compiles sigma/rules (and sigma/community), and refuses (exit 2, nothing written) a set that lost more than SIGMA_MAX_SHRINK_PCT percent of the cluster's rules, in total or in one source, and a set that brings a source the cluster does not run. No ConfigMap = first install = accepted. A smaller set, or a new source, on purpose: SIGMA_ACCEPT_RULES=<its exact rule count>.
	@$(call sigma_rules_compile,$(SIGMA_DIR)/sigma-rules.json,$(SIGMA_DIR)/cluster-sigma-rules)

sigma-rules-cm: sigma-rules-build ## Apply the rule set `sigma-rules-build` compiled and compared, as ConfigMap sigma-rules: plain JSON, or gzip past 900 KB (the matcher reads both). Stops, applying nothing, when a rule of ours is skipped or the set lost too much of the cluster's. Server-side: client-side apply copies the object into a 256 KiB annotation a large rule set exceeds. ThreatScoreJob re-reads it within minutes, no restart.
	$(KUBE) -n $(NS) create configmap sigma-rules --from-file=sigma-rules.json="$(SIGMA_DIR)/sigma-rules.json" \
	  --dry-run=client -o yaml | $(KUBE) apply --server-side --force-conflicts -f -

check-sigma-rules: ## Offline: every shipped Sigma rule (sigma/rules and sigma/community) compiles, or the report names why it is skipped.
	@python3 scripts/sigma-compile.py --check

flink-jobs: ## List Flink jobs + state via REST (safe — no client JVM in the JM pod).
	@$(KUBE) -n $(NS) exec flink-jobmanager-0 -- curl -s localhost:8081/jobs/overview \
	  | python3 -m json.tool 2>/dev/null \
	  || $(KUBE) -n $(NS) exec flink-jobmanager-0 -- curl -s localhost:8081/jobs/overview

flink-cancel: ## Cancel a Flink job via REST (safe — no client JVM). Usage: make flink-cancel JID=<jobid>
	@test -n "$(JID)" || { echo "usage: make flink-cancel JID=<jobid>   (list ids with 'make flink-jobs')"; exit 2; }
	$(KUBE) -n $(NS) exec flink-jobmanager-0 -- curl -sf -X PATCH "localhost:8081/jobs/$(JID)?mode=cancel" \
	  && echo "  ✓ cancel requested for $(JID) — confirm with 'make flink-jobs'"

hitl-reconcile: ## Drive the HITL loop from IRIS now: closed + verdict-tagged cases → Qdrant memory, sigma TP/FP, weight nudge. [MAX_CASES=n]
	@$(KUBE) -n $(NS) exec deploy/feedback-collector -- python -c 'import os,sys,hmac,hashlib,json,httpx; body=json.dumps({"max_cases":int(sys.argv[1] or 0)}).encode(); sig=hmac.new(os.environ["IRIS_WEBHOOK_SECRET"].encode(),body,hashlib.sha256).hexdigest(); r=httpx.post("http://localhost:8080/reconcile",content=body,headers={"x-iris-signature":sig,"content-type":"application/json"},timeout=600); print(json.dumps(r.json(),indent=2) if r.status_code<400 else (r.status_code,r.text))' "$(MAX_CASES)"
	@echo "  · awaiting_verdict = closed by a human with no verdict in any channel (tag, \`Analyst Verdict\` note, Outcome)"
	@echo "  · warning names the state: only platform closes, channels read but nobody adjudicated, or case_tags not reaching the sweep (a field fault, see field_report)"

##@ Deploy — AI, feedback & hunt

define llm_backup_url
url=$$($(site_env) LLM_BACKUP_URL) && cidr=$$($(site_env) LLM_BACKUP_EGRESS_CIDR) || exit 1
endef

define kira_backup_lane_note
@$(call llm_backup_url); \
 if [ -z "$$url" ]; then \
   echo "  NB Kira has no backup lane (no LLM_BACKUP_URL in $(SITE_ENV)): it runs on the in-cluster lanes alone."; \
 else \
   at=""; \
   if _out=$$($(site_env) --llm-backup 2>/dev/null); then eval "$$_out"; [ -z "$$host" ] || at=" at $$host:$$port$${peer:+ (tailscale peer $$peer)}"; \
   else re='^http://([A-Za-z0-9.-]+:[1-9][0-9]{0,4})/?$$'; if [[ "$$url" =~ $$re ]]; then at=" at $${BASH_REMATCH[1]}"; fi; fi; \
   models=$$(sed -nE 's/.*name: (REASONING|FALLBACK)_MODEL, *value: "([^"]+)".*/\2/p' $(K8S_DIR)/06-ai/kira-agent-deployment.yaml | sort -u | paste -sd ' ' -); \
   echo "  NB Kira's backup lane llm-backup$$at (LLM_BACKUP_URL in $(SITE_ENV)) serves from its own host's store:"; \
   echo "     pull and warm $${models:-the REASONING_MODEL and FALLBACK_MODEL of kira-agent-deployment.yaml} on that host — make ollama-status checks it."; \
 fi
endef

define llm_backup_parse
_out=$$($(site_env) --llm-backup) || { [ -z "$$_out" ] || printf '%s\n' "$$_out"; exit 1; }; \
 eval "$$_out"
endef

define llm_backup_reconcile
@$(call llm_backup_parse); \
 svc='{"apiVersion":"v1","kind":"Service","metadata":{"name":"llm-backup","namespace":"$(NS)","labels":{"app":"llm-backup"}},"spec":'; \
 pol='{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"kira-llm-backup-egress","namespace":"$(NS)","labels":{"app":"llm-backup"}},"spec":{"podSelector":{"matchLabels":{"app":"kira-agent"}},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"%s"}}],"ports":[{"protocol":"TCP","port":%s}]}]}}'; \
 if [ "$$lane" = none ]; then \
   $(KUBE) -n $(NS) delete service llm-backup --ignore-not-found >/dev/null || exit 1; \
   $(KUBE) -n $(NS) delete endpointslice -l kubernetes.io/service-name=llm-backup --ignore-not-found >/dev/null || exit 1; \
   $(KUBE) -n $(NS) delete networkpolicy kira-llm-backup-egress --ignore-not-found >/dev/null || exit 1; \
   echo "  llm-backup: not declared (no LLM_BACKUP_URL in $(SITE_ENV)) — Kira has no backup lane"; \
 elif [ "$$lane" = address ]; then \
   printf '{"apiVersion":"v1","kind":"List","items":[%s{"type":"ClusterIP","ports":[{"name":"http","port":11434,"targetPort":%s,"protocol":"TCP"}]}},{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"llm-backup-1","namespace":"$(NS)","labels":{"kubernetes.io/service-name":"llm-backup","endpointslice.kubernetes.io/managed-by":"site-env"}},"addressType":"IPv4","ports":[{"name":"http","port":%s,"protocol":"TCP"}],"endpoints":[{"addresses":["%s"]}]},'"$$pol"']}' "$$svc" "$$port" "$$port" "$$host" "$$host/32" "$$port" \
     | $(KUBE) -n $(NS) apply -f - >/dev/null || exit 1; \
   echo "  llm-backup → $$host:$$port$${peer:+ (tailscale peer $$peer)} (Service + EndpointSlice; Kira egress $$host/32:$$port)"; \
 else \
   printf '{"apiVersion":"v1","kind":"List","items":[%s{"type":"ExternalName","externalName":"%s","ports":[{"name":"http","port":11434,"protocol":"TCP"}]}},'"$$pol"']}' "$$svc" "$$host" "$$cidr" 11434 \
     | $(KUBE) -n $(NS) apply -f - >/dev/null || exit 1; \
   $(KUBE) -n $(NS) delete endpointslice -l kubernetes.io/service-name=llm-backup --ignore-not-found >/dev/null || exit 1; \
   echo "  llm-backup → ExternalName $$host (Kira egress $$cidr:11434)"; \
 fi
endef

ollama_gpu_ok = [[ "$$gpu" =~ ^[A-Za-z0-9,-]+$$ ]]
define ollama_gpu_reconcile
@data=""; changed=""; \
 for lane in $(OLLAMA_LANES); do \
   key=$$(printf '%s_GPU' "$$lane" | tr 'a-z-' 'A-Z_'); \
   gpu=$$($(site_env) "$$key") || exit 1; \
   $(ollama_gpu_ok) \
     || { echo "  ✗ $$key (in $(SITE_ENV) or its .example) is not all or a GPU UUID list — $$lane would start on no card"; exit 1; }; \
   was=$$($(KUBE) -n $(NS) get configmap ollama-gpu -o "jsonpath={.data.$$lane}" 2>/dev/null || true); \
   [ -z "$$was" ] || [ "$$was" = "$$gpu" ] || changed="$$changed $$lane"; \
   data="$$data\"$$lane\":\"$$gpu\","; \
 done; \
 printf '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ollama-gpu","namespace":"$(NS)"},"data":{%s}}' "$${data%,}" \
   | $(KUBE) -n $(NS) apply -f - >/dev/null || exit 1; \
 echo "  ollama-gpu → $$(printf '%s' "$${data%,}" | tr -d '"' | sed 's/,/, /g')"; \
 for lane in $$changed; do \
   if $(KUBE) -n $(NS) get deploy "$$lane" >/dev/null 2>&1; then \
     $(KUBE) -n $(NS) rollout restart deploy/"$$lane" >/dev/null || exit 1; \
     echo "  $$lane: its GPU changed — restarted"; \
   fi; \
 done
endef

ai-apply: ## Apply the AI tier in the site file's AI_LAYOUT: Kira's backup lane, the GPU each lane uses, k8s/06-ai/layouts/<layout>/ and k8s/06-ai/, then delete the objects of any other layout. deploy-ai runs it; alone it applies a layout or GPU change. Stops, applying nothing, while a bridge runs and the rendered tenant map secret/aletheia-tenant-iris-customers does not exist, or while the hand-written secret/aletheia-tenant-customers declares a tenant the rendered map does not file under the same IRIS customer (make tenant-iris-bind) and deploy/iris-mcp is absent or does not mount the rendered map; once iris-mcp mounts it, such a tenant is a ⚠ line and the apply goes on.
	$(tenant_maps_before_iris_mcp)
	$(call llm_backup_reconcile)
	$(call ollama_gpu_reconcile)
	$(KUBE) apply -f $(K8S_DIR)/06-ai/layouts/$(AI_LAYOUT)/
	@pair_after="Nothing after this step ran. Inside make deploy-all that leaves NOT applied: $(K8S_DIR)/07-feedback/ (P7: the HITL handler, the S3 collector, the Telegram bot), $(K8S_DIR)/08-hunt-engine/ (P8) and $(K8S_DIR)/09-cronjobs/ (P9); and not run: the rest of P6 (its waits for the model lanes and dfir-iris, the lake credential check of soc-data-mcp), verify-deploy and the restart onto the last build"; $(pair_fns) \
	 pair_try 2 $(KUBE) -n $(NS) get deploy iris-mcp --ignore-not-found -o jsonpath='{.spec.template}' \
	  || pair_unknown "the pod template of deploy/iris-mcp, read before $(K8S_DIR)/06-ai/ is applied (it was NOT applied)," "read twice, $(PAIR_ASK_GAP)s apart"; p_imt=$$v; \
	 echo "$(KUBE) apply -f $(K8S_DIR)/06-ai/"; $(KUBE) apply -f $(K8S_DIR)/06-ai/ \
	  || pair_stop 1 "the apply of $(K8S_DIR)/06-ai/ FAILED" "When it replaced iris-mcp before it failed: $$p_c3"; \
	 $(KUBE) -n $(NS) delete deployment,service,configmap -l 'aletheia.io/ai-layout,aletheia.io/ai-layout!=$(AI_LAYOUT)' --ignore-not-found \
	  || pair_stop 1 "the objects of another AI layout could NOT be deleted" "When the apply of $(K8S_DIR)/06-ai/ before it replaced iris-mcp: $$p_c3"; \
	 pair_try 2 $(KUBE) -n $(NS) get deploy iris-mcp --ignore-not-found -o jsonpath='{.spec.template}' \
	  || pair_unknown "the pod template of deploy/iris-mcp, read after $(K8S_DIR)/06-ai/ was applied," "read twice, $(PAIR_ASK_GAP)s apart"; \
	 pair_fresh=0; [ "$$p_imt" = "$$v" ] || pair_fresh=1; \
	 pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o name \
	  || pair_unknown "whether deploy/cep-iris-bridge exists" "asked twice, $(PAIR_ASK_GAP)s apart"; \
	 if [ -n "$$v" ]; then $(bridge_pair); else echo "  [order] no bridge is deployed yet: deploy-hunts creates it, after iris-mcp"; fi

deploy-ai: deploy-flink ## P6 — the tenant registry first (the knowledge store, its migrations, the publisher on this build, the tenants secrets.yaml declares in aletheia-tenant-customers registered, the tenant maps rendered), then Postgres + IRIS + Qdrant + Ollama + agents + MCP tool servers (iris/soc-data/ti-enrich).
	$(tenant_registry_up)
	@$(MAKE) --no-print-directory ai-apply
	$(KUBE) -n $(NS) delete deployment/tora-enricher service/tora-enricher networkpolicy/tora-enricher-egress --ignore-not-found
	@echo "[deploy-ai] waiting up to $(AI_ROLLOUT_TIMEOUT) for Ollama (init pulls ~6GB of models on first run) + DFIR-IRIS — NON-FATAL: a slow pull warns and the deploy continues"
	@for lane in $(OLLAMA_LANES); do \
	   KUBECTL="$(KUBE)" scripts/ollama-lane-state.sh $(NS) $$lane $(AI_ROLLOUT_TIMEOUT) || true; \
	 done
	@$(call rolled_out,deploy/dfir-iris,$(AI_ROLLOUT_TIMEOUT)) \
	  || echo "  ⚠ dfir-iris not Ready within $(AI_ROLLOUT_TIMEOUT) — deploy CONTINUES."
	$(call ch_agent_reader_consumer)

llm-backup: ## Render Kira's backup LLM lane (Service llm-backup) from LLM_BACKUP_URL in k8s/00-base/site.env, or delete it when unset — the step deploy-ai runs, alone.
	$(call llm_backup_reconcile)

deploy-feedback: deploy-ai ## P7 — IRIS webhook handler (HITL), the S3 collector + the Telegram bot (off until telegram-chatops is declared in secrets.yaml); the knowledge store and the tenant registry's publisher came up in P6, before the AI tier.
	-$(KUBE) -n $(NS) delete job knowledge-migrate --ignore-not-found
	$(KUBE) apply -f $(K8S_DIR)/07-feedback/
	$(call job_complete,knowledge-migrate,300)
	$(s3_collector_up)

define tenant_registry_up
	-$(KUBE) -n $(NS) delete job knowledge-migrate --ignore-not-found
	$(KUBE) apply -f $(K8S_DIR)/07-feedback/knowledge-postgres.yaml
	$(KUBE) -n $(NS) rollout status sts/knowledge-postgres --timeout=180s
	$(call job_complete,knowledge-migrate,300)
	$(KUBE) apply -f $(K8S_DIR)/07-feedback/tenant-registry.yaml
	@# The intake decides every pushed event on the registry: without a publisher a restarted intake pod loads nothing.
	@$(KUBE) -n $(NS) rollout status deploy/tenant-registry-publisher --timeout=180s \
	  || { echo "  ✗ deploy/tenant-registry-publisher is NOT Ready: STOPPING. An intake pod that restarts now loads no registry and sends every pushed event to the DLQ (registry_not_loaded). Read: kubectl -n $(NS) logs deploy/tenant-registry-publisher --tail=20 · make tenant-registry-status"; exit 1; }
	$(tenant_maps_up)
endef

define tenant_maps_up
	@b=$$(cat .code-sha.built 2>/dev/null || true); r=$$($(KUBE) -n $(NS) exec deploy/tenant-registry-publisher -c publisher -- cat /app/CODE_SHA 2>/dev/null | tr -d '\r\n' || true); \
	 if [ -n "$$b" ] && [ "$$r" != "$$b" ]; then \
	   echo "  [tenant-maps] the publisher runs build $${r:-unknown}, not $$b: restarting it onto the image this cluster holds"; \
	   $(KUBE) -n $(NS) rollout restart deploy/tenant-registry-publisher >/dev/null && $(KUBE) -n $(NS) rollout status deploy/tenant-registry-publisher --timeout=180s; \
	 fi
	$(tenant_bootstrap)
	@$(MAKE) --no-print-directory tenant-projections \
	  || { echo "  ✗ the tenant maps could NOT be rendered from the registry and written as rendered: STOPPING before the bridge. An iris-mcp without them files no alert of any tenant (each is held as unmapped). Read the lines above and make tenant-registry-status, then make tenant-projections and make deploy-all"; exit 1; }
	@out=$$($(tenant_registry_read) projections) \
	   && printf '%s\n' "$$out" | python3 -c 'import json,sys; a=[i for i in json.load(sys.stdin)["items"] if i["metadata"]["name"] == "$(notdir $(TENANT_CUSTOMERS_OBJECT))"][0]["metadata"]["annotations"]; u=a.get("aletheia.io/unbound-in-force"); u is not None or sys.exit("  ✗ the render does not say which tenants hold a source or credential and file under no IRIS customer: the publisher runs another build"); u=[t for t in u.split(",") if t]; [print("  ✗ tenant " + t + " holds a source or a credential in force and files under no IRIS customer: every alert of its logs is held as unmapped, for good. Run: make tenant-iris-bind TENANT=" + t + " IRIS_CUSTOMER=\"...\" AUTHOR=... APPROVER=...") for t in u]; sys.exit(1 if u else 0)' \
	   || { echo "  ✗ STOPPING before the bridge: a tenant whose logs can arrive files under no IRIS customer, or the registry could not say. Bind each tenant named above, then make deploy-all"; exit 1; }
endef
TENANT_CUSTOMERS_OBJECT = secret/aletheia-tenant-iris-customers
TENANT_CUSTOMERS_OLD = secret/aletheia-tenant-customers
define tenant_bootstrap
	@decl=$$(python3 scripts/secrets-file.py declared-tenants $(SECRETS_YAML)) \
	   || { printf '%s\n' "$$decl"; echo "  ✗ the tenants $(SECRETS_YAML) declares could NOT be read (the line above says why): none was registered. STOPPING before the tenant maps are rendered; then make tenant-bootstrap"; exit 2; }; \
	 [ -z "$$decl" ] || printf '%s\n' "$$decl" \
	   | $(KUBE) -n $(NS) exec -i deploy/tenant-registry-publisher -c publisher -- python -m tenant_registry.cli bootstrap-declared \
	   || { echo "  ✗ the tenants $(SECRETS_YAML) declares could NOT be registered (the line above says why): STOPPING before the tenant maps are rendered. Read make tenant-registry-status, then make tenant-bootstrap"; exit 1; }
endef
tenant_maps_order = In this order: make secrets-fill && make secrets; make build-agents load-images; $$pubstep; then for each tenant named above, and each that the stop of make deploy-tenant-registry or make deploy-all names, make tenant-iris-bind TENANT=<t> IRIS_CUSTOMER='<name>' AUTHOR=... APPROVER=..., or for a tenant make tenant-list does not show make tenant-add CUSTOMER=... TENANT=<t> IRIS_CUSTOMER='<name>' LEGAL_NAME=... AUTHOR=... APPROVER=...; then make deploy-all
tenant_maps_pub_restart = make kb-migrate; kubectl -n $(NS) rollout restart deploy/tenant-registry-publisher (the publisher must run this build: its /app/CODE_SHA must be .code-sha.built)
tenant_maps_pub_deploy = make deploy-tenant-registry (deploy/tenant-registry-publisher is not deployed: this migrates the registry and brings the publisher up on this build; while a tenant that holds a source or a credential in force is unbound it stops before the S3 collector, and the binds that follow, then make deploy-all, finish it)
define tenant_maps_before_iris_mcp
	@br=$$($(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o name) \
	   && cm=$$($(KUBE) -n $(NS) get $(TENANT_CUSTOMERS_OBJECT) --ignore-not-found -o json) \
	   && old=$$($(KUBE) -n $(NS) get $(TENANT_CUSTOMERS_OLD) --ignore-not-found -o json) \
	   && im=$$($(KUBE) -n $(NS) get deploy iris-mcp --ignore-not-found -o jsonpath='{.metadata.name}{" "}{.spec.template.spec.volumes[*].secret.secretName}') \
	   && pub=$$($(KUBE) -n $(NS) get deploy tenant-registry-publisher --ignore-not-found -o name) \
	   || { echo "  ✗ whether a bridge runs, $(TENANT_CUSTOMERS_OBJECT) exists, $(TENANT_CUSTOMERS_OLD) exists, deploy/iris-mcp mounts either and deploy/tenant-registry-publisher is deployed could NOT be asked: nothing applied"; exit 1; }; \
	 pubstep="$(tenant_maps_pub_restart)"; [ -n "$$pub" ] || pubstep="$(tenant_maps_pub_deploy)"; \
	 [ -z "$$br" ] || [ -n "$$cm" ] \
	   || { echo "  ✗ $(TENANT_CUSTOMERS_OBJECT) is not in namespace $(NS) while a bridge runs: the iris-mcp this apply may start would read no tenant and hold every alert as unmapped. Nothing applied. $(tenant_maps_order)"; exit 1; }; \
	 case " $$im " in (*" $(notdir $(TENANT_CUSTOMERS_OLD)) "*) st="deploy/iris-mcp still mounts $(TENANT_CUSTOMERS_OLD)";; (*" $(notdir $(TENANT_CUSTOMERS_OBJECT)) "*) st=;; ("  ") st="There is no deploy/iris-mcp (torn down, or not deployed yet)";; (*) st="deploy/iris-mcp mounts neither Secret";; esac; \
	 [ -z "$$old" ] || printf '%s\n' "$$old" | CM="$$cm" ST="$$st" python3 -c 'import base64,json,os,sys; d=lambda o: {k: base64.b64decode(v).decode("utf-8", "replace").strip() for k, v in (o.get("data") or {}).items()}; s=d(json.load(sys.stdin)); c=os.environ["CM"]; m=d(json.loads(c)) if c.strip() else {}; bad=[k + " -> " + json.dumps(v) + " (map: " + (json.dumps(m[k]) if k in m else "absent") + ")" for k, v in sorted(s.items()) if m.get(k) != v]; st=os.environ["ST"]; bad and print(("  ✗ $(TENANT_CUSTOMERS_OLD) declares tenants that $(TENANT_CUSTOMERS_OBJECT) does not file under the same IRIS customer: " + "; ".join(bad) + ". " + st + ", and the iris-mcp this apply may start reads only the map and would hold every alert of such a tenant as unmapped. Nothing applied. Each way out: bind or add each such tenant, in the order below; a tenant the map files under another name is set once in the registry: read make tenant-history TENANT=<t>; a tenant the registry holds as deleted, or sys filed under another name, cannot be bound: take its key out of the aletheia-tenant-customers document in $(K8S_DIR)/00-base/secrets.yaml, then make secrets; when $(TENANT_CUSTOMERS_OLD) is no longer meant to declare any tenant: remove its document from $(K8S_DIR)/00-base/secrets.yaml and run kubectl -n $(NS) delete secret aletheia-tenant-customers.") if st else ("  ⚠ $(TENANT_CUSTOMERS_OLD) is read by nothing (deploy/iris-mcp mounts $(TENANT_CUSTOMERS_OBJECT) and not it) and declares tenants that $(TENANT_CUSTOMERS_OBJECT) does not file under the same IRIS customer: " + "; ".join(bad) + ". To end this warning: bind or add each such tenant (make tenant-iris-bind, make tenant-add); a tenant the registry holds as deleted cannot be bound: take its key out of the aletheia-tenant-customers document in $(K8S_DIR)/00-base/secrets.yaml, then make secrets; or remove the aletheia-tenant-customers document from $(K8S_DIR)/00-base/secrets.yaml and run kubectl -n $(NS) delete secret aletheia-tenant-customers")); sys.exit(1 if bad and st else 0)' \
	   || { echo "  $(tenant_maps_order)"; exit 1; }
endef

define s3_collector_up
	@$(MAKE) --no-print-directory s3-collector-egress
	@$(KUBE) -n $(NS) rollout status deploy/s3-collector --timeout=180s \
	  || echo "  ⚠ deploy/s3-collector is NOT Ready after 180s: the deploy goes on and ends non-zero on it (the collector is asked again at the end). No s3-pull source is read until it is Ready; pushed logs and the path from an alert to a case are not affected. Read: kubectl -n $(NS) describe pod -l app=s3-collector · kubectl -n $(NS) logs deploy/s3-collector --tail=20 (a Secret it mounts is missing: make secrets-fill && make secrets; secret/vector-intake-tls: make deploy-pipeline)"
endef
s3_collector_verdict = $(ask_fns) \
  if pair_try 2 $(KUBE) -n $(NS) get deploy s3-collector -o jsonpath='{.status.readyReplicas}'; then \
    case "$$v" in (""|0) echo "  ✗ deploy/s3-collector is NOT Ready: no s3-pull source is read. Pushed logs and the path from an alert to a case are not affected, and nothing else of the deploy waited on it. Look: kubectl -n $(NS) describe pod -l app=s3-collector"; exit 1;; esac; \
    echo "  ✓ deploy/s3-collector is Ready"; \
  else echo "  ✗ whether deploy/s3-collector is Ready could NOT be asked (asked twice, $(PAIR_ASK_GAP)s apart; kubectl said: $${err:-none}). Pushed logs and the path from an alert to a case do not depend on it. Look: kubectl -n $(NS) describe pod -l app=s3-collector"; exit 2; fi
s3_collector_deferred = ⚠ [verify] the one workload not Ready is deploy/s3-collector, on no path from an alert to a case: make deploy-all goes on and its last line asks the collector again

##@ Knowledge store

.PHONY: kb-migrate kb-status kb-reindex
define secrets_in_cluster
	@ss=$$(python3 -c 'import sys, yaml; p = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d.get("kind") == "Job" and d["metadata"]["name"] == sys.argv[2]][0]["spec"]["template"]["spec"]; print(" ".join(sorted({r["name"] for c in (p.get("initContainers") or []) + p["containers"] for e in c.get("env") or [] for r in [(e.get("valueFrom") or {}).get("secretKeyRef")] if r and not r.get("optional")} | {v["secret"]["secretName"] for v in p.get("volumes") or [] if v.get("secret") and not v["secret"].get("optional")})))' $(K8S_DIR)/$(2) $(3) 2>/dev/null) \
	   || { echo "  ✗ which Secrets job/$(3) reads could NOT be read from $(K8S_DIR)/$(2): nothing applied"; exit 2; }; \
	 for s in $(1) $$ss; do \
	   v=$$($(KUBE) -n $(NS) get secret $$s --ignore-not-found -o name) \
	     || { echo "  ✗ whether secret/$$s is in namespace $(NS) could NOT be asked: nothing applied"; exit 2; }; \
	   [ -n "$$v" ] || { echo "  ✗ secret/$$s is not in namespace $(NS): nothing applied. Run: make secrets-fill && make secrets"; exit 2; }; \
	 done
endef

kb-migrate: ## Apply the schema migrations of knowledge-postgres and reconcile its application roles, in a Job as the database's admin: the knowledge store's, then the tenant registry's (schema tenant_registry). Free when nothing is missing. Exit 2, nothing applied, while a Secret the Job reads is not in the cluster (make secrets-fill && make secrets); the Job fails before any migration, naming the image, when python-tools is older than this build (make build-agents load-images).
	$(call secrets_in_cluster,,07-feedback/knowledge-postgres.yaml,knowledge-migrate)
	-$(KUBE) -n $(NS) delete job knowledge-migrate --ignore-not-found
	$(KUBE) apply -f $(K8S_DIR)/07-feedback/knowledge-postgres.yaml
	$(KUBE) -n $(NS) rollout status sts/knowledge-postgres --timeout=180s
	$(call job_complete,knowledge-migrate,300)

kb-status: ## Is the memory layer alive and does the store hold it: per tenant Qdrant points by kind, closed cases with and without a verdict, recall hits and uses, records by kind and attestation, index lag, and the tenant-isolation probe. An unreachable source is named. [DAYS=30] A completed read exits 0 with its verdict; STRICT=1 returns it (1 ATTENTION or FAIL, 4 UNMEASURED).
	@$(KUBE) -n $(NS) get deploy/feedback-collector -o name >/dev/null 2>&1 \
	  || { echo "  ✗ deploy/feedback-collector could not be read in namespace $(NS): kb-status runs in that pod"; exit 2; }
	@$(KUBE) -n $(NS) exec -i deploy/feedback-collector -c app -- env "STRICT=$(STRICT)" "KB_STATUS_DAYS=$(DAYS)" python - < scripts/kb-status.py

kb-reindex: ## Write the Qdrant index from the knowledge store: what lags, or ALL=1 every record (a wiped Qdrant, another embedding model). [TENANT=t] [DRY=1] Exit 0 with the counts; STRICT=1 returns 1 when a record failed.
	@$(KUBE) -n $(NS) get deploy/feedback-collector -o name >/dev/null 2>&1 \
	  || { echo "  ✗ deploy/feedback-collector could not be read in namespace $(NS): kb-reindex runs in that pod"; exit 2; }
	@$(KUBE) -n $(NS) exec -i deploy/feedback-collector -c app -- env "STRICT=$(STRICT)" "KB_TENANT=$(TENANT)" "KB_ALL=$(ALL)" "KB_DRY=$(DRY)" python - < scripts/kb-reindex.py

CHANGE_TEXT = ID PERSON ACCOUNTS HOSTS NAMESPACES WORKLOADS ACTIONS FROM TO AUTHOR APPROVER REASON CASE STEPS OTHERS
.PHONY: change-record
change-record: ## Work a tenant announces before it is done, so a case can tell an administrator's deployment from an attacker's use of the same tools. DO=list TENANT=t · DO=close TENANT=t ID=CHG-1 AUTHOR=name · DO=add TENANT=t ID=CHG-1 PERSON="who does it" ACCOUNTS=as-the-log-writes-them ACTIONS=kind[:reason]|rule_id one or more of HOSTS= NAMESPACES= WORKLOADS=namespace/name FROM=2026-12-26T01:00+07:00 TO=... AUTHOR=who-declares APPROVER=a-second-person [REASON=] [STEPS=<file of the whole command lines the work starts, in order, one a line; HOSTS= is then every host they run on and no other: each must show a launch of the work in the log, and one that shows none, or that the case does not hold, ends no case>]; lists take commas · once the work is done, DO=confirm TENANT=t ID=CHG-1 CASE=77 AUTHOR=a-second-person [OTHERS=<file of the command lines other accounts started meanwhile that are the host's own>]. The person who does the work neither approves nor confirms it. What a record announces is written once: close it and add another id to change it. It stops no alert and no case. It supports a benign reading of a case, and ends one FP only when it lists its steps, the log holds them all and nothing beside them, and that case's run is confirmed. Exit 2 refused, nothing written.
	@$(KUBE) -n $(NS) get deploy/feedback-collector -o name >/dev/null 2>&1 \
	  || { echo "  ✗ deploy/feedback-collector could not be read in namespace $(NS): change-record runs in that pod"; exit 2; }
	@$(foreach v,$(CHANGE_TEXT),$(v)=$(call tenant_text,$(v));) \
	  for f in "$$STEPS" "$$OTHERS"; do [ -z "$$f" ] || [ -r "$$f" ] || { echo "  ✗ refused, nothing written: $$f cannot be read"; exit 2; }; done; \
	  $(KUBE) -n $(NS) exec deploy/feedback-collector -c app -- python -m feedback_collector.change_records "$(DO)" --tenant="$(TENANT)" \
	  --id="$$ID" --person="$$PERSON" --accounts="$$ACCOUNTS" --hosts="$$HOSTS" --namespaces="$$NAMESPACES" --workloads="$$WORKLOADS" \
	  --actions="$$ACTIONS" --from="$$FROM" --to="$$TO" --author="$$AUTHOR" --approver="$$APPROVER" --reason="$$REASON" --case="$$CASE" \
	  --steps="$${STEPS:+$$(cat "$$STEPS")}" --others="$${OTHERS:+$$(cat "$$OTHERS")}"

##@ Tenant registry

define tenant_registry
	@$(KUBE) -n $(NS) get deploy/tenant-registry-publisher -o name >/dev/null 2>&1 \
	  || { echo "  ✗ deploy/tenant-registry-publisher could not be read in namespace $(NS): the registry's command line runs in that pod (make deploy-tenant-registry)"; exit 2; }
	@$(foreach v,$(TENANT_FREE_TEXT),$(v)=$(call tenant_text,$(v));) \
	  $(KUBE) -n $(NS) exec deploy/tenant-registry-publisher -c publisher -- env "STRICT=$(STRICT)" python -m tenant_registry.cli $(1)
endef
TENANT_FREE_TEXT = AUTHOR APPROVER REASON LEGAL_NAME TIER SLA CONTACTS PREFIX IRIS_CUSTOMER
tenant_registry_read = $(KUBE) -n $(NS) exec deploy/tenant-registry-publisher -c publisher -- python -m tenant_registry.cli
tenant_text = '$(subst ','\'',$(value $(1)))'
TENANT_CHANGE = --author="$$AUTHOR" --approver="$$APPROVER" --reason="$$REASON"
TENANT_CUSTOMER = --legal-name="$$LEGAL_NAME" --tier="$$TIER" --sla="$$SLA" --contacts="$$CONTACTS" --tz="$(TIMEZONE)" --retention-days="$(RETENTION_DAYS)" --onboarding="$(ONBOARDING)"

.PHONY: deploy-tenant-registry tenant-add tenant-customer-set tenant-set tenant-suspend tenant-resume \
        tenant-delete tenant-source-add tenant-source-set tenant-source-delete tenant-credential-issue \
        tenant-credential-revoke tenant-credential-purge tenant-list tenant-history tenant-registry-status \
        tenant-registry-republish tenant-s3-credential-set tenant-s3-credential-drop s3-collector-egress \
        s3-source-status s3-source-retry intake-status tenant-iris-bind tenant-projections tenant-bootstrap
deploy-tenant-registry: ## Bring the tenant registry to an existing cluster: the topic soc-tenant-registry with its three users and grants (reruns redpanda-topic-init), schema tenant_registry and its role in knowledge-postgres (reruns knowledge-migrate), then the publisher and the S3 collector. Restarts no other workload. Needs the registry's, the collector's and the knowledge-migrate Job's Secrets (exit 2, nothing applied, naming the first missing: make secrets-fill && make secrets) and an image that carries python/tenant_registry and python/s3_collector (make build-agents load-images).
	$(call secrets_in_cluster,tenant-registry-credentials tenant-registry-kafka-credentials vector-intake-kafka-credentials s3-collector-kafka-credentials s3-source-credentials,07-feedback/knowledge-postgres.yaml,knowledge-migrate)
	@v=$$($(KUBE) -n $(NS) get secret vector-intake-tls --ignore-not-found -o jsonpath='{.data.tls\.crt}') \
	   || { echo "  ✗ whether secret/vector-intake-tls holds the intake's server certificate could NOT be asked: nothing applied"; exit 2; }; \
	 [ -n "$$v" ] || { echo "  ✗ secret/vector-intake-tls, the intake's server certificate the S3 collector mounts, is not issued in namespace $(NS): nothing applied. make deploy-pipeline issues it from the intake CA (or make intake-tls-issue), then make deploy-tenant-registry"; exit 2; }
	-$(KUBE) -n $(NS) delete job redpanda-topic-init --ignore-not-found
	$(KUBE) apply -f $(K8S_DIR)/02-streaming/redpanda/topic-init-job.yaml
	$(call job_complete,redpanda-topic-init,300)
	$(tenant_registry_up)
	$(KUBE) apply -f $(K8S_DIR)/07-feedback/s3-collector.yaml
	$(s3_collector_up)
	@$(s3_collector_verdict)

tenant-add: ## Add a tenant, and its customer when the registry does not hold it yet, in one change; with IRIS_CUSTOMER its cases and IRIS Alerts are filed under that IRIS customer (iris-mcp creates it); without it the tenant takes no source and no credential until make tenant-iris-bind. Then renders the tenant maps (make tenant-projections). CUSTOMER=id TENANT=id AUTHOR=name APPROVER=other-name [IRIS_CUSTOMER="..." LEGAL_NAME="..." TIER= SLA= CONTACTS="critical=a@b,high=c@d" TIMEZONE=Asia/Ho_Chi_Minh RETENTION_DAYS= ONBOARDING=onboarding|live|offboarded] [EPS= DAILY=] [REASON="..."] Exit 2 refused, nothing changed.
	$(call tenant_registry,tenant-add --customer="$(CUSTOMER)" --tenant="$(TENANT)" --eps="$(EPS)" --daily="$(DAILY)" --iris-customer="$$IRIS_CUSTOMER" $(TENANT_CUSTOMER) $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory tenant-projections

tenant-bootstrap: ## Register each tenant the aletheia-tenant-customers document of k8s/00-base/secrets.yaml declares (read from that file on this host, never from the cluster), with no AUTHOR and no APPROVER, then render the tenant maps; make deploy-all and make deploy-tenant-registry run the same step. Only adds a tenant the registry does not hold and binds one it holds unbound; a tenant bound to another name, deleted, or whose name the registry refuses is not changed, and one line says why. Free to run again; without that document it does nothing.
	@$(KUBE) -n $(NS) get deploy/tenant-registry-publisher -o name >/dev/null 2>&1 \
	  || { echo "  ✗ deploy/tenant-registry-publisher could not be read in namespace $(NS): the registry's command line runs in that pod (make deploy-tenant-registry)"; exit 2; }
	$(tenant_bootstrap)
	@$(MAKE) --no-print-directory tenant-projections

tenant-iris-bind: ## Name the IRIS customer a tenant's cases and IRIS Alerts are filed under (iris-mcp creates a missing one), then render the tenant maps. Set once: the same name again changes nothing and exits 0, another name is refused; no two tenants share one. Restarts nothing. TENANT=id IRIS_CUSTOMER="..." AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,iris-bind --tenant="$(TENANT)" --iris-customer="$$IRIS_CUSTOMER" $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory tenant-projections

tenant-customer-set: ## Change what the registry records about a customer; a field not named keeps its value; then render the tenant maps (a new TIMEZONE reaches hunt-engine). CUSTOMER=id AUTHOR= APPROVER= [LEGAL_NAME= TIER= SLA= CONTACTS= TIMEZONE= RETENTION_DAYS= ONBOARDING=] [REASON=]
	$(call tenant_registry,customer-set --customer="$(CUSTOMER)" $(TENANT_CUSTOMER) $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory tenant-projections

tenant-set: ## Change a tenant's limits; the intake receives them with the tenant's records. TENANT=id AUTHOR= APPROVER= [EPS=events-per-second] [DAILY=events-per-day] [REASON=]
	$(call tenant_registry,tenant-set --tenant="$(TENANT)" --eps="$(EPS)" --daily="$(DAILY)" $(TENANT_CHANGE))

tenant-suspend: ## Suspend a tenant, or one of its sources with SOURCE=: its records are republished as suspended. Deletes nothing. TENANT=id [SOURCE=id] AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,suspend --tenant="$(TENANT)" --source="$(SOURCE)" $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory s3-collector-egress

tenant-resume: ## Resume a suspended tenant, or one of its sources with SOURCE=. TENANT=id [SOURCE=id] AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,resume --tenant="$(TENANT)" --source="$(SOURCE)" $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory s3-collector-egress

tenant-delete: ## Delete a tenant: every credential it holds is revoked and nothing leaves that state. Its rows stay for the record, its stored data follows retention. It leaves both tenant maps (its alerts are held as unmapped) and keeps its IRIS customer, which no other tenant may take. The S3 key of each of its s3-pull sources is removed from secrets.yaml and the cluster (make tenant-s3-credential-drop), also when the egress policy could not be rendered; exit 3 with one line per step that failed, naming the command that finishes it. TENANT=id AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,tenant-delete --tenant="$(TENANT)" $(TENANT_CHANGE))
	@erc=0; $(MAKE) --no-print-directory s3-collector-egress \
	   || { echo "  ⚠ the collector's egress policy was NOT rendered again after the delete of $(TENANT): make s3-collector-egress"; erc=3; }; \
	 $(MAKE) --no-print-directory tenant-projections \
	   || { echo "  ⚠ the tenant maps were NOT rendered again after the delete of $(TENANT), so iris-mcp still files its alerts: make tenant-projections"; erc=3; }; \
	 rc=0; out=$$($(tenant_registry_read) list --tenant="$(TENANT)") || rc=$$?; \
	 if [ "$$rc" -ne 0 ]; then [ -z "$$out" ] || printf '%s\n' "$$out"; \
	   echo "  ⚠ the sources of $(TENANT) could not be listed, so no S3 key was removed: make tenant-list TENANT=$(TENANT), then for each s3-pull source make tenant-s3-credential-drop TENANT=$(TENANT) SOURCE=<id>"; exit 3; fi; \
	 for s in $$(printf '%s\n' "$$out" | awk -v p="  $(TENANT)/" 'index($$0, p) == 1 && index($$0, ": s3-pull | ") { s = substr($$0, length(p) + 1); print substr(s, 1, index(s, ":") - 1) }'); do \
	   $(MAKE) --no-print-directory tenant-s3-credential-drop TENANT="$(TENANT)" SOURCE="$$s" \
	     || { echo "  ⚠ the S3 key of $(TENANT)/$$s was NOT removed: make tenant-s3-credential-drop TENANT=$(TENANT) SOURCE=$$s"; erc=3; }; \
	 done; exit "$$erc"

tenant-source-add: ## Add a source to a tenant that files under an IRIS customer (refused, exit 2, until make tenant-iris-bind), with its networks (at least one; a range wider than /8, or /32 for IPv6, or overlapping loopback, unspecified, 0.0.0.0/8, 240.0.0.0/4, IPv4-mapped, NAT64, link-local, multicast or the platform's own networks is refused, but the node's cni0 address 10.42.0.1/32 for a source of tenant lab: a shipper on the platform's own host). A push source: the networks it sends from. An s3-pull source: the networks its bucket's endpoint answers from (the collector may leave the cluster to them and nowhere else), with BUCKET= REGION= [S3_ENDPOINT=scheme://host[:port], default AWS S3 of the region] [PREFIX=]; it gets its collector credential in the same change and waits for the customer's key (make tenant-s3-credential-set). Restarts nothing. TENANT=id SOURCE=id CHANNEL=webhook|syslog|syslog-mtls|s3-pull NETWORKS=cidr[,cidr] [LOG_TYPE=auto|vendor] AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,source-add --tenant="$(TENANT)" --source="$(SOURCE)" --channel="$(CHANNEL)" --networks="$(NETWORKS)" --log-type="$(LOG_TYPE)" --bucket="$(BUCKET)" --region="$(REGION)" --endpoint="$(S3_ENDPOINT)" --prefix="$$PREFIX" $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory s3-collector-egress

tenant-source-set: ## Replace a source's declared networks (the whole list), its log type, or both. TENANT=id SOURCE=id [NETWORKS=cidr[,cidr]] [LOG_TYPE=auto|vendor] AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,source-set --tenant="$(TENANT)" --source="$(SOURCE)" --networks="$(NETWORKS)" --log-type="$(LOG_TYPE)" $(TENANT_CHANGE))
	@$(MAKE) --no-print-directory s3-collector-egress

tenant-source-delete: ## Delete a source: every credential it holds is revoked and nothing leaves that state; its rows stay for the record and its id is never reused. For an s3-pull source the collector stops reading it, its endpoint leaves the collector's egress policy and the customer's key is removed from secrets.yaml and the cluster, also when the egress policy could not be rendered; exit 3 with one line per step that failed, naming the command that finishes it. TENANT=id SOURCE=id AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,source-delete --tenant="$(TENANT)" --source="$(SOURCE)" $(TENANT_CHANGE))
	@erc=0; $(MAKE) --no-print-directory s3-collector-egress \
	   || { echo "  ⚠ the collector's egress policy was NOT rendered again after the delete of $(TENANT)/$(SOURCE): make s3-collector-egress"; erc=3; }; \
	 rc=0; out=$$($(tenant_registry_read) s3-reference --tenant="$(TENANT)" --source="$(SOURCE)" 2>&1) || rc=$$?; \
	 case "$$rc:$$out" in \
	   0:*) $(MAKE) --no-print-directory tenant-s3-credential-drop TENANT="$(TENANT)" SOURCE="$(SOURCE)" \
	          || { echo "  ⚠ the S3 key of $(TENANT)/$(SOURCE) was NOT removed: make tenant-s3-credential-drop TENANT=$(TENANT) SOURCE=$(SOURCE)"; erc=3; } ;; \
	   2:"[tenant-registry] refused: "*) ;; \
	   *) [ -z "$$out" ] || printf '%s\n' "$$out"; echo "  ⚠ whether $(TENANT)/$(SOURCE) holds an S3 key could not be looked up, so none was removed: make tenant-s3-credential-drop TENANT=$(TENANT) SOURCE=$(SOURCE)"; erc=3;; \
	 esac; exit "$$erc"

define s3_reference
ref=$$($(tenant_registry_read) s3-reference --tenant="$(TENANT)" --source="$(SOURCE)") \
	   || { printf '%s\n' "$$ref"; echo "  ✗ nothing changed: the registry named no s3-pull source $(TENANT)/$(SOURCE) (make tenant-list TENANT=$(TENANT))"; exit 2; }; \
	 case "$$ref" in s3c_[0-9a-f][0-9a-f]*) ;; *) echo "  ✗ nothing changed: the registry answered something that is not a credential reference"; exit 2;; esac
endef

tenant-s3-credential-set: ## File, or replace, the customer's READ-ONLY S3 key of an s3-pull source: read from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and the optional AWS_SESSION_TOKEN (an STS token expires: set it again before it does) of your environment, never from an argument, written into k8s/00-base/secrets.yaml under the source's reference and applied. Restarts nothing: the collector reads the key at its next turn. TENANT=id SOURCE=id
	@test -n "$${AWS_ACCESS_KEY_ID:-}" -a -n "$${AWS_SECRET_ACCESS_KEY:-}" \
	  || { echo "  ✗ export AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY first (AWS_SESSION_TOKEN only for STS credentials)"; exit 2; }
	@test -f $(K8S_DIR)/00-base/secrets.yaml \
	  || { echo "  ✗ no $(K8S_DIR)/00-base/secrets.yaml: make secrets-fill builds it from the template"; exit 2; }
	@$(s3_reference); \
	 AWS_SESSION_TOKEN="$${AWS_SESSION_TOKEN:-}" python3 scripts/secrets-file.py set-entry $(K8S_DIR)/00-base/secrets.yaml $(K8S_DIR) s3-source-credentials \
	   "$$ref.access-key=AWS_ACCESS_KEY_ID,$$ref.secret-key=AWS_SECRET_ACCESS_KEY,$$ref.session-token=AWS_SESSION_TOKEN"
	@$(MAKE) --no-print-directory secrets
	@echo "  ✓ the key of $(TENANT)/$(SOURCE) is filed. The collector reads it at its next turn, once the kubelet has shown the changed Secret to the running pod (about a minute). Watch: make s3-source-status"

tenant-s3-credential-drop: ## Remove the customer's S3 key of an s3-pull source from k8s/00-base/secrets.yaml and from the cluster. The source then waits for a key and says so in make s3-source-status. TENANT=id SOURCE=id
	@test -f $(K8S_DIR)/00-base/secrets.yaml \
	  || { echo "  ✗ no $(K8S_DIR)/00-base/secrets.yaml: nothing to remove a key from"; exit 2; }
	@$(s3_reference); \
	 python3 scripts/secrets-file.py drop-entry $(K8S_DIR)/00-base/secrets.yaml $(K8S_DIR) s3-source-credentials \
	   "$$ref.access-key,$$ref.secret-key,$$ref.session-token"
	@$(MAKE) --no-print-directory secrets

s3-collector-egress: ## Render the S3 collector's egress NetworkPolicy s3-collector-egress-sources from the registry's active s3-pull sources and apply it: the collector may leave the cluster to those endpoints' declared networks on their ports and nowhere else; with no active source the policy admits nothing. Restarts nothing. Every make target that adds, changes, suspends, resumes or deletes a source or a tenant runs it.
	@out=$$($(tenant_registry_read) s3-egress) \
	   || { printf '%s\n' "$$out"; echo "  ✗ the registry did not render the collector's egress policy: the policy the cluster holds is UNCHANGED and may not match the registry. Run: make s3-collector-egress"; exit 3; }; \
	 printf '%s\n' "$$out" | python3 -c 'import json,sys; p=json.load(sys.stdin); a=p["metadata"]["annotations"]; print("  [s3-egress] registry version " + a["aletheia.io/registry-version"] + ", sources: " + (a["aletheia.io/sources"] or "none") + "; " + ("; ".join("TCP %d to %s" % (r["ports"][0]["port"], ", ".join(t["ipBlock"]["cidr"] for t in r["to"])) for r in p["spec"]["egress"]) or "no way out of the cluster"))' \
	   || { echo "  ✗ what the registry rendered is not a NetworkPolicy: nothing applied"; exit 3; }; \
	 printf '%s\n' "$$out" | $(KUBE) apply -f -

TENANT_MAP_READERS = iris-mcp:/etc/aletheia-tenant-customers hunt-engine:/etc/aletheia-tenant-timezones
PROJECTION_WAIT_S := 180
tenant-projections: ## Render the two tenant maps from the registry and write them: secret/aletheia-tenant-iris-customers (each bound tenant's IRIS customer, and the platform's own sys) that iris-mcp files cases by, written whole (created, or replaced, never merged) and read back, and configmap/aletheia-tenant-timezones (each tenant's customer's zone) that hunt-engine reads; a tenant not bound or deleted is in neither. Then waits up to PROJECTION_WAIT_S, from its first look, for each reader that mounts the map to read the render and says when it did; a reader that does not mount it yet is named and not waited for. Restarts nothing. Every target that adds, binds or deletes a tenant or changes a customer runs it. Exit 3 when nothing was rendered or a map could not be written; exit 4 when the Secret read back after the write is not the render, or could not be read; a reader not yet showing the render is a ⚠ line, exit 1 with STRICT=1.
	@out=$$($(tenant_registry_read) projections) \
	   || { printf '%s\n' "$$out"; echo "  ✗ the registry did not render the tenant maps: $(TENANT_CUSTOMERS_OBJECT) and configmap/aletheia-tenant-timezones are UNCHANGED and may not match the registry. Run: make tenant-projections"; exit 3; }; \
	 digests=$$(printf '%s\n' "$$out" | python3 -c 'import base64,json,sys; sys.excepthook = lambda *e: None; m={i["metadata"]["name"]: i for i in json.load(sys.stdin)["items"]}; cn = "$(notdir $(TENANT_CUSTOMERS_OBJECT))"; c, z = m[cn], m["aletheia-tenant-timezones"]; c["kind"] == "Secret" or sys.exit(1); a = c["metadata"]["annotations"]; t = sorted((k, base64.b64decode(v).decode()) for k, v in c["data"].items() if k != "registry.digest"); zs = [l for l in z["data"]["zones.txt"].splitlines() if l and not l.startswith("#")]; print("  [tenant-maps] registry version " + a["aletheia.io/registry-version"] + "; IRIS customers: " + ", ".join(k + "=" + v for k, v in t) + "; time zones: " + (", ".join(zs) or "none") + "; not bound, held as unmapped: " + (a["aletheia.io/unbound"] or "none") + ("; of them holding a source or credential: " + a["aletheia.io/unbound-in-force"] if a.get("aletheia.io/unbound-in-force") else "") + ("; zone left out, not IANA: " + a["aletheia.io/bad-zones"] if a["aletheia.io/bad-zones"] else "") + ("; zone left out, the publisher image has no time zone database: " + a["aletheia.io/zones-unchecked"] if a.get("aletheia.io/zones-unchecked") else ""), file=sys.stderr); print("/etc/aletheia-tenant-customers $(TENANT_CUSTOMERS_OBJECT) " + base64.b64decode(c["data"]["registry.digest"]).decode()); print("/etc/aletheia-tenant-timezones configmap/aletheia-tenant-timezones " + z["data"]["registry.digest"])') \
	   || { echo "  ✗ what the registry rendered is not the two tenant maps: nothing applied"; exit 3; }; \
	 printf '%s\n' "$$out" | python3 -c 'import json,sys; l=json.load(sys.stdin); l["items"]=[i for i in l["items"] if i["kind"] == "ConfigMap"]; print(json.dumps(l))' | $(KUBE) apply -f - \
	   || { echo "  ✗ configmap/aletheia-tenant-timezones could NOT be applied: the cluster may hold the old map, and $(TENANT_CUSTOMERS_OBJECT) is UNCHANGED. Run: make tenant-projections"; exit 3; }; \
	 sec=$$(printf '%s\n' "$$out" | python3 -c 'import json,sys; print(json.dumps([i for i in json.load(sys.stdin)["items"] if i["kind"] == "Secret"][0]))'); \
	 had=$$($(KUBE) -n $(NS) get $(TENANT_CUSTOMERS_OBJECT) --ignore-not-found -o json) \
	   || { echo "  ✗ whether $(TENANT_CUSTOMERS_OBJECT) exists could NOT be asked: it is UNCHANGED and may not match the registry. Run: make tenant-projections"; exit 3; }; \
	 how=create; [ -z "$$had" ] || how=$$(printf '%s\n' "$$had" | SEC="$$sec" python3 -c 'import json,os,sys; g=json.load(sys.stdin); print("replace" if g.get("type", "Opaque") == json.loads(os.environ["SEC"])["type"] and not g.get("immutable") else "recreate")' 2>/dev/null) \
	   || { echo "  ✗ what $(TENANT_CUSTOMERS_OBJECT) holds could NOT be read: it is UNCHANGED and may not match the registry. Run: make tenant-projections"; exit 3; }; \
	 if [ "$$how" = recreate ]; then \
	   echo "  · $(TENANT_CUSTOMERS_OBJECT) is of another type or immutable, which a replace cannot change: deleting it and creating it again"; \
	   $(KUBE) -n $(NS) delete $(TENANT_CUSTOMERS_OBJECT) \
	     || { echo "  ✗ $(TENANT_CUSTOMERS_OBJECT) could NOT be deleted to be created again: it is UNCHANGED, not the render, and iris-mcp files cases by what it holds. Look: kubectl -n $(NS) describe $(TENANT_CUSTOMERS_OBJECT); then make tenant-projections"; exit 3; }; \
	   how=create; \
	 fi; \
	 printf '%s\n' "$$sec" | $(KUBE) $$how -f - \
	   || { echo "  ✗ $(TENANT_CUSTOMERS_OBJECT) could NOT be written ($$how): it may be absent or not match the registry, and iris-mcp files cases by what it holds. Run: make tenant-projections"; exit 3; }; \
	 live=$$($(KUBE) -n $(NS) get $(TENANT_CUSTOMERS_OBJECT) -o json) \
	   || { echo "  ✗ $(TENANT_CUSTOMERS_OBJECT) could NOT be read back after the $$how: whether it holds this render is UNKNOWN, and iris-mcp files cases by what it holds. Run: make tenant-projections"; exit 4; }; \
	 printf '%s\n' "$$live" | SEC="$$sec" HOW="$$how" python3 -c 'import json,os,sys; w=json.loads(os.environ["SEC"]); g=json.load(sys.stdin); d=sorted(k for k in set(w["data"]) | set(g.get("data") or {}) if w["data"].get(k) != (g.get("data") or {}).get(k)) + ([] if g.get("type") == w["type"] else ["(type)"]); d and print("  ✗ $(TENANT_CUSTOMERS_OBJECT) read back after the " + os.environ["HOW"] + " is not this render: " + ", ".join(d) + " differ (missing, added or changed). iris-mcp files cases by what it holds: STOPPING. Look: kubectl -n $(NS) describe $(TENANT_CUSTOMERS_OBJECT); then make tenant-projections"); sys.exit(1 if d else 0)' \
	   || exit 4; \
	 echo "  ✓ $(TENANT_CUSTOMERS_OBJECT) holds this render, read back after the $$how"; \
	 late=0; ta=$$(date +%s); \
	 for r in $(TENANT_MAP_READERS); do \
	   d=$${r%%:*}; dir=$${r#*:}; obj=$$(printf '%s\n' "$$digests" | awk -v k="$$dir" '$$1 == k {print $$2}'); want=$$(printf '%s\n' "$$digests" | awk -v k="$$dir" '$$1 == k {print $$3}'); \
	   vols=$$($(KUBE) -n $(NS) get deploy "$$d" --ignore-not-found -o jsonpath='{.metadata.name}{" "}{.spec.template.spec.volumes[*].configMap.name}{" "}{.spec.template.spec.volumes[*].secret.secretName}') \
	     || { echo "  ⚠ whether deploy/$$d mounts $$obj could NOT be asked: not waited for. Look: kubectl -n $(NS) get deploy $$d"; late=1; continue; }; \
	   if [ -z "$$vols" ]; then echo "  - deploy/$$d is not deployed: it mounts the map when it starts"; continue; fi; \
	   case " $$vols " in (*" $${obj#*/} "*) ;; (*) echo "  - deploy/$$d does not mount $$obj yet: it reads what it mounts until a deploy rolls it onto this map; not waited for"; continue;; esac; \
	   seen=""; t0=$$(date +%s); \
	   while :; do \
	     seen=$$($(KUBE) -n $(NS) exec deploy/$$d -- cat "$$dir/registry.digest" 2>/dev/null || true); \
	     [ "$$seen" != "$$want" ] || break; [ $$(( $$(date +%s) - t0 )) -lt $(PROJECTION_WAIT_S) ] || break; sleep 5; \
	   done; \
	   if [ "$$seen" = "$$want" ]; then echo "  ✓ deploy/$$d reads this render ($$want), $$(( $$(date +%s) - t0 ))s after it was first asked, $$(( $$(date +%s) - ta ))s after the apply"; \
	   else echo "  ⚠ deploy/$$d does not read this render after $(PROJECTION_WAIT_S)s: it reads $${seen:-no map} (want $$want), and decides on that until its kubelet shows it the new one. Look: kubectl -n $(NS) describe pod -l app=$$d"; late=1; fi; \
	 done; \
	 if [ "$$late" = 1 ] && [ "$(STRICT)" = 1 ]; then exit 1; fi

s3-source-status: ## Read only. What each S3 source did, from the collector's own state: object versions listed, read, failed, gone and waiting, events the intake acknowledged, the newest object read and the oldest not read, bucket listings and their failures, batches the intake refused, and why a source is not read; then, from soc-unparsed and soc-dlq, how many events of each S3 source matched no parser or failed in the normalizer. A count that could not be read is UNMEASURED, never 0. Exit 3 when the collector's state could not be read.
	@$(KUBE) -n $(NS) exec deploy/s3-collector -c collector -- python -m s3_collector.status \
	  || { echo "  ✗ UNMEASURED: the collector's state could not be read (kubectl -n $(NS) get deploy/s3-collector)"; exit 3; }
	@for t in soc-unparsed soc-dlq; do \
	   f=$$(mktemp); \
	   if $(KUBE) -n $(NS) exec redpanda-0 -c redpanda -- rpk topic consume $$t -o :end -f '%v\n' > "$$f" 2>/dev/null; then \
	     python3 scripts/s3-source-counts.py $$t < "$$f"; \
	   else echo "$$t: UNMEASURED, the topic could not be read through redpanda-0"; fi; \
	   rm -f "$$f"; \
	 done

intake-status: ## Read only. Which sources send wrongly, since when, why and how many, over the last HOURS (default 24): events the intake refused, per reason, address, credential, tenant and source, from its counts of each 5 s period (record.COUNT_PERIOD_S) in the lake (tenant sys; as old as the lake's newest commit); then old-dated events, those dated more than 259200 s (72 h) before their arrival by the lake's own reading of `time` (the normalizer sent to soc-old-events those whose `time` it read as RFC 3339 with a zone), per tenant, vendor and product, with their oldest and newest time, from the lake; then events of accepted sources the normalizer could not parse (soc-unparsed) or dropped (soc-dlq), per tenant, source and reason, read from the topics. A count that could not be read is UNMEASURED, never 0, with the first error line the lake answered. [HOURS=24]
	@h="$(or $(HOURS),24)"; case "$$h" in ''|*[!0-9]*) echo "  ✗ HOURS must be a whole number; got '$$h'"; exit 2;; esac; \
	 f=$$(mktemp); e=$$(mktemp); \
	 why() { w=$$(grep -m1 -E 'Code: [0-9]+|Exception' "$$e" || grep -m1 . "$$e"); [ -z "$$w" ] || printf ': %s' "$$w"; }; \
	 if $(KUBE) -n $(NS) exec deploy/clickhouse -- clickhouse-client -q "$$(python3 scripts/intake-status.py sql $$h)" > "$$f" 2>"$$e"; then \
	   python3 scripts/intake-status.py refusals "$$h" < "$$f"; \
	 else echo "refused at the intake: UNMEASURED, the lake could not be read through deploy/clickhouse$$(why)"; fi; \
	 if $(KUBE) -n $(NS) exec deploy/clickhouse -- clickhouse-client -q "$$(python3 scripts/intake-status.py old-sql $$h)" > "$$f" 2>"$$e"; then \
	   python3 scripts/intake-status.py old "$$h" < "$$f"; \
	 else echo "old-dated events: UNMEASURED, the lake could not be read through deploy/clickhouse$$(why)"; fi; \
	 T=$$(( ($$(date +%s) - h * 3600) * 1000 )); E=$$(( $$(date +%s) * 1000 )); \
	 for t in soc-unparsed soc-dlq; do \
	   if $(KUBE) -n $(NS) exec redpanda-0 -c redpanda -- rpk topic consume $$t -o "@$$T:$$E" -f '%v\n' > "$$f" 2>/dev/null; then \
	     python3 scripts/intake-status.py failures $$t < "$$f"; \
	   else echo "$$t: UNMEASURED, the topic could not be read through redpanda-0"; fi; \
	 done; rm -f "$$f" "$$e"

s3-source-retry: ## Put a source's failed S3 objects back to be read on the collector's next turn, attempts at 0, instead of waiting for their next attempt time (make s3-source-status shows it). Restarts nothing. TENANT=id SOURCE=id [KEY="object key"] Exit 0 done or nothing failed, 2 the collector's state holds no such source, 3 the state could not be changed or the collector not reached.
	@key=$(call tenant_text,KEY); rc=0; \
	 $(KUBE) -n $(NS) exec deploy/s3-collector -c collector -- python -m s3_collector.status retry "$(TENANT)" "$(SOURCE)" $${key:+--key="$$key"} || rc=$$?; \
	 case "$$rc" in 0|2|3) exit "$$rc";; esac; \
	 echo "  ✗ the collector's state was not reached (kubectl -n $(NS) get deploy/s3-collector)"; exit 3

tenant-credential-issue: ## Issue a credential for a source of a tenant that files under an IRIS customer (refused, exit 2, until make tenant-iris-bind) and print its value ONCE: it is stored nowhere, only its SHA-256 is. Its first valid use within 30 days activates it for good; unused by then, the registry revokes it (activation_expired). A leaked key is replaced by revoke, then issue. An s3-pull source's credential (KIND=token) is the collector's own derived token: nothing is printed, no activation, and it is how that token is replaced after make tenant-credential-revoke. TENANT=id SOURCE=id KIND=token|syslog-key AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,credential-issue --tenant="$(TENANT)" --source="$(SOURCE)" --kind="$(KIND)" $(TENANT_CHANGE))

tenant-credential-revoke: ## Revoke a credential: its record is republished as revoked. CREDENTIAL=cred_... (make tenant-list) AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,credential-revoke --credential="$(CREDENTIAL)" $(TENANT_CHANGE))

tenant-credential-purge: ## Publish the tombstone of a credential revoked more than a day ago (refused before), so the topic can drop its record; the registry keeps the row. CREDENTIAL=cred_... AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,credential-purge --credential="$(CREDENTIAL)" $(TENANT_CHANGE))

tenant-list: ## The registry: customers, tenants, sources with their networks, credentials by id and state (issued, activation deadline, activated at, revoked at and why), and the credentials the activation deadline revokes within 7 days unless used (none while the intake reports no activations). Never a credential's value. [TENANT=id] [JSON=1]
	$(call tenant_registry,list --tenant="$(TENANT)" $(if $(JSON),--json))

tenant-history: ## Who changed what in the registry, newest first, with the state before and after. AUTHOR and APPROVER are declared names, a record and not a control. [TENANT=id] [LIMIT=50]
	$(call tenant_registry,history --tenant="$(TENANT)" --limit="$(LIMIT)")

tenant-registry-status: ## Is the registry published: outbox rows waiting and the age of the oldest, whether the intake reports activations (no report read: nothing is revoked at its deadline, ATTENTION), and what the registry's role can reach outside its schema (nothing). A completed read exits 0 with its verdict; STRICT=1 returns 1 for ATTENTION or FAIL.
	$(call tenant_registry,status)

tenant-registry-republish: ## Queue every record of the registry for publication again: how soc-tenant-registry is rebuilt from the registry. The publisher also publishes the whole registry by itself every minute. AUTHOR= APPROVER= [REASON=]
	$(call tenant_registry,republish $(TENANT_CHANGE))

deploy-hunts: deploy-feedback ## P8 — bundle hunts/ + hunt-engine (Pillar 3).
	@pair_after="Because of this stop $(K8S_DIR)/08-hunt-engine/ (hunt-engine and its hunts) was NOT applied; inside make deploy-all neither was $(K8S_DIR)/09-cronjobs/ (P9), and verify-deploy and the restart onto the last build did not run"; $(bridge_pair)
	$(KUBE) apply -f $(K8S_DIR)/08-hunt-engine/
	cm=$$($(KUBE) -n $(NS) get configmap hunt-engine-hunts --ignore-not-found -o name); \
	if [ -n "$$cm" ]; then $(hunts_cm) | $(KUBE) replace -f -; else $(hunts_cm) | $(KUBE) create -f -; fi
	$(KUBE) -n $(NS) rollout restart deploy/hunt-engine
	$(KUBE) -n $(NS) rollout status  deploy/hunt-engine --timeout=120s

hunts_cm = $(KUBE) -n $(NS) create configmap hunt-engine-hunts \
  $$(for f in hunts/*.yaml hunts/operations/*.yaml hunts/*.j2; do echo "--from-file=$$(basename $$f)=$$f"; done) \
  --dry-run=client -o yaml | $(KUBE) label --local -f - app=hunt-engine -o yaml

.PHONY: bridge-resync
bridge-resync: ## Bring iris-mcp and the bridge onto one build, iris-mcp first, and prove it: what every stop of a deploy, of refresh-images and of this recipe names. Waits for iris-mcp and asks it whether its case state store takes a stamped decision (a not-ready answer RESTARTS iris-mcp once and asks again; the second answer stops). Then: RESTARTS iris-mcp when it is not on the build last built here, applies the bridge's manifest, RESTARTS cep-iris-bridge when the two run different builds or the bridge has no ready replica (a bridge scaled to 0 comes back), waits for it and reads both builds again. Restarts nothing when they already run one build on an unchanged manifest, and then waits until a bridge pod is Ready. A question kubectl does not answer exits 2 and restarts nothing. Then says when feedback-collector is not on that build and names the command that restarts it (it is not restarted here).
	@pair_after="make bridge-resync applies nothing else"; $(bridge_pair); $(collector_on_pair)

hunt-sql-check: ## Validate EVERY hunt's SQL against the LIVE lake schema (EXPLAIN — no data scanned). Catches a column that does not exist or a type ClickHouse refuses.
	@python3 scripts/check-hunt-sql.py $(if $(V),-v,)

hunt-retro: ## Retro-hunt sweep NOW (run after an onboarding backfill). Refreshes the ClickHouse link store first, so hunts that read it (c2_beacon_periodic) see the new data. Optional: D=<ingest_days> H=<horizon_days> TIMEOUT=<s wait> REFRESH_TIMEOUT=<s>.
	@for kv in 'D=$(D)' 'H=$(H)' 'TIMEOUT=$(TIMEOUT)' 'REFRESH_TIMEOUT=$(REFRESH_TIMEOUT)'; do \
	   [[ "$${kv#*=}" =~ ^[0-9]*$$ ]] || { echo "  ⛔ $$kv is not a whole number — D and H are days, TIMEOUT seconds: make hunt-retro D=2 H=1 TIMEOUT=7200"; exit 2; }; \
	 done; \
	 if $(KUBE) -n $(NS) get cronjob entity-graph-refresh >/dev/null 2>&1; then \
	   j="entity-graph-refresh-retro-$$(date +%s)"; w=$(or $(REFRESH_TIMEOUT),1200); n=0; st=""; \
	   echo "── refreshing the link store first: the CronJob runs every 30 min, and soc.network_pairs_daily is what the beacon hunt reads ──"; \
	   if $(KUBE) -n $(NS) create job --from=cronjob/entity-graph-refresh "$$j" >/dev/null; then \
	     while [ $$n -lt $$w ]; do \
	       st=" $$($(KUBE) -n $(NS) get job "$$j" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}' 2>/dev/null || true)"; \
	       case "$$st" in *" Complete "*|*" Failed "*) break ;; esac; \
	       sleep 5; n=$$((n + 5)); \
	     done; \
	     case "$$st" in \
	       *" Complete "*) echo "  ✓ job/$$j complete" ;; \
	       *" Failed "*)   echo "  ⚠ job/$$j FAILED ($(KUBE) -n $(NS) logs job/$$j) — the store-based hunts read the store as it was" ;; \
	       *)              echo "  ⚠ job/$$j still running after $${w}s — the store-based hunts may read it before this data lands" ;; \
	     esac; \
	   else echo "  ⚠ could not start a refresh Job — the store-based hunts read the store as it was"; fi; \
	 else echo "  ⚠ CronJob entity-graph-refresh is not deployed (make deploy-cronjobs) — nothing refreshes the store the beacon hunt reads"; fi; \
	 rc=0; $(KUBE) -n $(NS) exec -i deploy/hunt-engine -c scheduler -- python - \
	   $(if $(D),ingest_days=$(D)) $(if $(H),horizon_days=$(H)) budget=$(or $(TIMEOUT),3600) \
	   < scripts/hunt-retro.py || rc=$$?; \
	 if [ "$$rc" = 0 ]; then :; \
	 elif [ "$$rc" = 75 ]; then \
	   echo "  (the sweep is still running in the pod — see above. This target is not failing.)"; \
	 elif [ "$$rc" = 64 ]; then \
	   echo "  ⛔ the arguments were refused (the line above says which) — fix the command line; the scheduler is fine."; exit 2; \
	 else \
	   echo "  ✗ the retro sweep FAILED — a broken component, not a slow one. Do not re-run blindly:"; \
	   echo "    kubectl -n $(NS) logs deploy/hunt-engine -c scheduler --tail=50"; \
	   exit 1; \
	 fi

deploy-cronjobs: deploy-hunts ## P9 — janitor + backups + attestation + entity-graph-refresh CronJobs.
	-$(KUBE) -n $(NS) delete job soc-backups-init --ignore-not-found
	$(KUBE) apply -f $(K8S_DIR)/09-cronjobs/
	$(call job_complete,soc-backups-init,300)

.PHONY: db-restore-check
db-restore-check: ## Prove a database backup restores: ONE dump of DB=iris, DB=iceberg or DB=knowledge from soc-backups (BACKUP=<object name>, default the newest) is loaded into a throwaway Postgres inside a Job — never the live database — and every table's row count must equal the dump's; DB=clickhouse (BACKUP=<YYYY-MM-DD>) loads each table into a clickhouse-local and compares it to the rows the server sent. GUARD: APPLY=1.
	@db='$(DB)'; bk='$(BACKUP)'; job="db-restore-check-$$db"; re='^[A-Za-z0-9._-]*$$'; \
	 case "$$db" in \
	   iris|iceberg|knowledge) cj=backup-restore-check; dir="postgres/$$db"; bj="backup-$$db-pg"; into="a Postgres" ;; \
	   clickhouse)   cj=clickhouse-restore-check; dir=clickhouse; bj=backup-clickhouse; into="a clickhouse-local" ;; \
	   *) echo "  ✗ DB=iris, DB=iceberg, DB=knowledge or DB=clickhouse (got '$$db')"; exit 2 ;; \
	 esac; \
	 [[ "$$bk" =~ $$re ]] || { echo "  ✗ BACKUP is a name under s3://soc-backups/$$dir/ (got '$$bk')"; exit 2; }; \
	 if [ "$(APPLY)" != 1 ]; then \
	   echo "  ⚠ db-restore-check needs APPLY=1. It will replace job/$$job with one made from the suspended"; \
	   echo "    CronJob $$cj: fetch $${bk:-the newest $$db backup} from soc-backups, load it into $$into"; \
	   echo "    inside that pod (no listener, no live-database credential), compare row counts."; \
	   echo "  run:  make db-restore-check DB=$$db$${bk:+ BACKUP=$$bk} APPLY=1"; exit 2; \
	 fi; \
	 $(KUBE) -n $(NS) delete job "$$job" --ignore-not-found >/dev/null || { echo "  ✗ could not remove the previous job/$$job — no restore was attempted"; exit 2; }; \
	 $(KUBE) -n $(NS) create job "$$job" --from=cronjob/$$cj --dry-run=client -o json \
	   | python3 -c 'import json,sys; j=json.load(sys.stdin); w={"RESTORE_DB": sys.argv[1], "RESTORE_BACKUP": sys.argv[2]}; p=j["spec"]["template"]["spec"]; es=[e for c in p.get("initContainers", []) + p["containers"] for e in c.get("env", []) if e["name"] in w]; [e.update(value=w[e["name"]]) for e in es]; gone=sorted(set(w) - {e["name"] for e in es}); sys.exit("the restore CronJob no longer declares " + " ".join(gone)) if gone else json.dump(j, sys.stdout)' "$$db" "$$bk" \
	   | $(KUBE) -n $(NS) create -f - >/dev/null \
	   || { echo "  ✗ job/$$job was not created (the reason is above) — the CronJob ships with make deploy-cronjobs"; exit 2; }; \
	 echo "[db-restore-check] job/$$job: $${bk:-the newest $$db backup} into $$into (Job deadline 1200s)…"; \
	 st=""; n=0; \
	 while [ $$n -lt 1260 ]; do \
	   st=" $$($(KUBE) -n $(NS) get job "$$job" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}' 2>/dev/null || true)"; \
	   case "$$st" in *" Complete "*|*" Failed "*) break ;; esac; \
	   sleep 5; n=$$((n + 5)); \
	 done; \
	 fetch=$$($(KUBE) -n $(NS) logs "job/$$job" -c fetch 2>&1 || true); \
	 echo "  ── fetch ──"; printf '%s\n' "$$fetch" | sed 's/^/    /'; \
	 case "$$fetch" in \
	   *"[restore] fetched "*) \
	     restore=$$($(KUBE) -n $(NS) logs "job/$$job" -c restore 2>&1 || true); \
	     echo "  ── restore ──"; printf '%s\n' "$$restore" | sed 's/^/    /' ;; \
	   *"[restore] no "*" under s3://"*) \
	     if [ -n "$$bk" ]; then echo "  ✗ no $$bk under s3://soc-backups/$$dir/ — the listing above is what exists"; exit 2; fi; \
	     echo "  ✗ nothing to restore: no $$db backup exists yet — CronJob $$bj has not run on this cluster."; \
	     echo "    Take one now, wait for it to complete, then re-run this target:"; \
	     echo "      $(KUBE) -n $(NS) create job --from=cronjob/$$bj $$bj-now"; \
	     exit 2 ;; \
	 esac; \
	 case "$$st" in \
	   *" Complete "*) echo "  ✓ restored and verified — the [restore] VERIFIED line above is the record" ;; \
	   *" Failed "*) \
	     case "$${restore:-}" in \
	       *"[restore] FAILED — "*) echo "  ✗ RESULT: this backup is NOT restorable as taken (the [restore] FAILED line above says why)"; \
	                                [ -z "$(STRICT)" ] || exit 1 ;; \
	       *) echo "  ✗ job/$$job failed before it could compare (the cause is above) — a fault of this check, no verdict on the backup"; exit 2 ;; \
	     esac ;; \
	   *)              echo "  ✗ job/$$job reached neither Complete nor Failed in 1260s — no verdict"; exit 2 ;; \
	 esac

trigger-hunt: ## Manually fire a hunt:  HUNT=dormant_account_burst
	@test -n "$(HUNT)" || (echo "set HUNT=<name>"; exit 2)
	$(KUBE) -n $(NS) exec deploy/hunt-engine -- \
	  wget -qO- --post-data='' http://localhost:8080/trigger/$(HUNT)

define list_destroy
	@echo "── $(1):"
	@out=$$($(2) 2>/dev/null || echo READ_FAILED); \
	 case "$$out" in \
	   *READ_FAILED*) echo "   ⚠ could NOT be read — this screen is INCOMPLETE";; \
	   "")            echo "   (none)";; \
	   *)             printf '%s\n' "$$out" | awk 'NF{print "   "$$0}';; \
	 esac
endef

define confirm_destroy
	@if [ "$(FORCE)" = "1" ]; then echo "  (FORCE=1 — confirmation skipped)"; else \
	   printf "\nType '%s' to confirm PERMANENT deletion of %s (Ctrl-C aborts · 120s): " "$(1)" "$(2)"; \
	   _rc=0; read -t 120 _a || _rc=$$?; \
	   if [ "$$_rc" -gt 128 ]; then echo ""; echo "  ⏹ no answer in 120s — NOTHING was deleted."; exit 1; \
	   elif [ "$$_rc" -ne 0 ]; then echo ""; echo "  ⏹ stdin closed, so nobody can confirm — NOTHING was deleted. FORCE=1 for an unattended run."; exit 1; fi; \
	   [ "$$_a" = "$(1)" ] || { echo "  ⏹ aborted — NOTHING was deleted."; exit 1; }; \
	 fi
endef

##@ Bring-up & access

up: ## Install or bring up, one shot, in this order: make scan (stops here, before anything is installed or downloaded, when the host's NVIDIA cards cannot hold the AI layout, naming what was found, what is missing and the choices; SKIP_HOST_SCAN=1 goes on) → setup-host (with the site file's lab parts) → basalt-pull --up (only when the site file or AI_LAYOUT already names dual-basalt: pulls the CUDA 13 build bases and the SHA-256-verified NVFP4 pack; never edits the site file, never prompts for sudo; on dual with a 12.x heavy GPU it prints one opt-in line) → secrets-fill (keeps every value you declared, generates what is unset) → the intake CA (the one secrets.yaml holds is kept; created into it only when none exists anywhere) → one preflight of the host and of every input a layer refuses on (exit 2 naming all that is missing, before anything is applied) → download the container images and the models that are absent (about 27 GB on a fresh host) → build images+jar → load into k3s → secrets → deploy-all → submit Flink jobs. Ends with: Next: make next-steps.
	@$(HOST_SCAN) --up
	$(MAKE) require-sudo
	@rc=0; $(SETUP_HOST) || rc=$$?; \
	 [ "$$rc" -ne 3 ] || echo "  ⏹ STOPPED — reboot for the new NVIDIA driver, then \`make up\` again."; \
	 exit "$$rc"
	@SITE_ENV='$(SITE_ENV)' OLLAMA_STORE='$(OLLAMA_STORE)' AI_LAYOUT_OVERRIDE='$(if $(filter command line environment,$(origin AI_LAYOUT)),$(AI_LAYOUT),)' bash scripts/basalt-pull.sh --up && $(MAKE) --no-print-directory require-sudo
	@f=0; c=0; h=0; p=0; \
	 echo "[up] secrets.yaml: each value you declared is kept, each key still unset is generated (never printed)"; \
	 $(MAKE) --no-print-directory secrets-fill || f=$$?; \
	 echo "[up] the intake's CA, which customers pin"; \
	 KUBE="$(KUBE)" NS=$(NS) SECRETS_FILE=$(SECRETS_YAML) bash scripts/intake-tls.sh ca-ensure || c=$$?; \
	 if [ "$${SKIP_HOST_PREFLIGHT:-}" != "1" ]; then SITE_ENV='$(SITE_ENV)' AI_LAYOUT='$(if $(filter command line environment,$(origin AI_LAYOUT)),$(AI_LAYOUT),)' bash scripts/preflight-host.sh --up || h=$$?; fi; \
	 ( $(deploy_preflight) ) || p=$$?; \
	 if [ "$$f" -ne 0 ] || [ "$$c" -ne 0 ] || [ "$$h" -ne 0 ] || [ "$$p" -ne 0 ]; then \
	   echo ""; \
	   echo "  ⏹ STOPPED BEFORE BUILDING — nothing has been applied and nothing is broken. What stopped it:"; \
	   [ "$$f" -eq 0 ] || echo "     · secrets.yaml could not be filled — the [up] secrets.yaml section above"; \
	   [ "$$c" -eq 0 ] || echo "     · the intake CA — the [up] intake's CA section above"; \
	   [ "$$h" -eq 0 ] || echo "     · a HOST prerequisite (the ✗ lines and the ⏹ command under the host checks above)"; \
	   [ "$$p" -eq 0 ] || echo "     · a layer input — the ✗ lines under [preflight] above"; \
	   echo "     This is the preflight, not a failure: do what each named section says, then"; \
	   echo "     \`make up\` again. It resumes from here."; \
	   exit 2; \
	 fi
	@[ "$${SKIP_HOST_PREFLIGHT:-}" = "1" ] || SITE_ENV='$(SITE_ENV)' OLLAMA_STORE='$(OLLAMA_STORE)' MAKE='$(MAKE)' AI_LAYOUT='$(if $(filter command line environment,$(origin AI_LAYOUT)),$(AI_LAYOUT),)' bash scripts/preflight-host.sh --fetch
	$(MAKE) require-sudo
	$(MAKE) build-agents
	$(MAKE) load-images
	$(MAKE) secrets
	$(MAKE) deploy-all
	$(MAKE) deploy-flink-jobs
	@echo ""
	@echo "  ✅ Aletheia UP — images built+loaded, all phases deployed, 4 Flink jobs submitted."
	@echo "     (build/deploy are still separate targets — use them to iterate without a full rebuild)"
	@echo "     Next: make next-steps"

deploy-all: deploy-cronjobs verify-deploy ## End-to-end deploy + post-deploy verify.
	@echo "[deploy] restarting the deployments that run the locally-built image…"
	@pair_after="Every layer was applied. Because of this stop the workloads on our images were NOT all restarted onto the last build and make verify-running-code did not run: run make deploy-all again afterwards"; \
	 deps=$$($(KUBE) -n $(NS) get deploy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.template.spec.containers[*].image}{"\n"}{end}' \
	         | awk '/aletheia-soc\//{print $$1}' | sort -u); \
	 if [ -z "$$deps" ]; then \
	   echo "  ⚠ no Deployment runs an aletheia-soc/ image: nothing to roll, which is itself odd"; \
	 else \
	   echo "$$deps" | tr '\n' ' ' | sed 's/^/  rolling: /'; echo ""; \
	   $(iris_mcp_first); \
	   deps=$$(echo "$$deps" | grep -vx iris-mcp || true); \
	   [ -z "$$deps" ] || $(KUBE) -n $(NS) rollout restart $$(echo "$$deps" | sed 's|^|deploy/|' | tr '\n' ' ') >/dev/null \
	     || pair_stop 1 "the deployments after iris-mcp could NOT be restarted" "iris-mcp was restarted onto the image this cluster holds and the bridge was not. When that is another build: $$p_c3"; \
	   if grep -qx cep-iris-bridge <<<"$$deps"; then pair_proved 1 1; fi; \
	   for d in $$deps; do \
	     if [ "$$d" = cep-iris-bridge ]; then continue; fi; \
	     $(KUBE) -n $(NS) rollout status deploy/$$d --timeout=540s >/dev/null 2>&1 \
	       || echo "  ⚠ deploy/$$d did not become ready in 540s: $$($(call left_running,deploy/$$d))"; \
	   done; \
	   echo "  ✅ every deployment on the locally-built image was RESTARTED"; \
	 fi
	@echo ""
	@echo "[deploy] which build is actually running…"
	@rc=0; $(MAKE) --no-print-directory verify-running-code || rc=$$?; \
	 echo "[deploy] the content pointer…"; $(MAKE) --no-print-directory content-drift \
	   || echo "  ⚠ content: whether the pointer keeps another bundle than the images' baseline could NOT be read: make content-status"; \
	 echo "[deploy] the S3 collector…"; s3=0; ( $(s3_collector_verdict) ) || s3=$$?; \
	 [ "$$rc" -eq 0 ] || exit "$$rc"; exit "$$s3"
	@echo ""
	@echo "─────────────────────────────────────────────────────────────"
	@echo "  ✅ Aletheia SOC v0.1 deployed and verified."
	@echo "─────────────────────────────────────────────────────────────"
	@echo "  Next steps (ordered runbook):   make next-steps"

.PHONY: next-steps
next-steps: ## Ordered post-deploy runbook: open the UIs → onboard a tenant → send logs and read them back → smoke test → debug an empty hop → HITL. Prints commands only.
	@echo ""
	@echo "  ── Aletheia post-deploy runbook — run in this order ────────────────"
	@echo "  1. Open every UI over the VPN (host Tailscale IP; Ctrl-C stops all). Without Tailscale it binds"
	@echo "     127.0.0.1 only: reach it with ssh -L, or set PF_ADDRESS to a VPN address you trust:"
	@echo "       make port-forward"
	@echo "  2. Onboard a tenant, one source and its credential (AUTHOR/APPROVER are recorded names):"
	@echo "       make tenant-add CUSTOMER=<c> LEGAL_NAME='<name>' TENANT=<t> IRIS_CUSTOMER='<name>' AUTHOR=<a> APPROVER=<b>"
	@echo "       make tenant-iris-bind TENANT=<t> IRIS_CUSTOMER='<name>' AUTHOR=<a> APPROVER=<b>   # only when tenant-add had no IRIS_CUSTOMER"
	@echo "       make tenant-source-add TENANT=<t> SOURCE=<s> CHANNEL=webhook NETWORKS=<sender-cidr> LOG_TYPE=auto AUTHOR=<a> APPROVER=<b>"
	@echo "         # NETWORKS must hold every address that sends, the smoke test's and a test curl's included"
	@echo "       make tenant-credential-issue TENANT=<t> SOURCE=<s> KIND=token AUTHOR=<a> APPROVER=<b>   # printed ONCE: keep it outside the repo, mode 600"
	@echo "       make -s intake-ca-cert > aletheia-intake-ca.crt   # what the sender pins"
	@echo "       make intake-tls-check"
	@echo "  3. Send logs, then read back what arrived:"
	@echo "       Wazuh:        the platform runs no Wazuh manager: onboard yours as a source (step 2, one per tenant),"
	@echo "                     its shipper posting archives.json to /ingest (infrastructure/host-apps/wazuh/archive-shipper.yaml)"
	@echo "       Files:        make push-raw-logs DIR=<dir> TENANT=<t> KEY_FILE=<file> HOST=<cluster-host>   # a CHANNEL=syslog source, KIND=syslog-key"
	@echo "       S3 bucket:    make tenant-source-add ... CHANNEL=s3-pull BUCKET=<b> REGION=<r>, then make tenant-s3-credential-set TENANT=<t> SOURCE=<s>"
	@echo "       Read back:    make intake-status · make s3-source-status · make wazuh-verify-collection HOST=<substr>"
	@echo "  4. Smoke test the whole path with a few benign Atomic-style events. On this host, with a test tenant (lab)"
	@echo "     and token it makes itself; or as your tenant, from an address in its source's NETWORKS with kubectl access:"
	@echo "       make smoke-test SETUP=1"
	@echo "       make smoke-test TENANT=<t> TOKEN_FILE=<file> [CONFIRM=1 when it is no test tenant]"
	@echo "  5. A hop is empty (a source sends and nothing lands):"
	@echo "       make intake-status                        # refused by the intake, per reason"
	@echo "       make debug-dataflow TENANT=<t>            # the first broken hop and what to run next"
	@echo "       make debug-all > debug.txt                # the full dump, for an incident"
	@echo "  6. HITL: an analyst closes a case WITH one of the verdict tags; the feedback-collector sweeps IRIS"
	@echo "     every HITL_SWEEP_INTERVAL_S (default 900s). One pass now:"
	@echo "       make hitl-reconcile"
	@echo "  ────────────────────────────────────────────────────────────────────"

PF_ADDRESS ?=
PF_UIS := dfir-iris:8443 flink-jobmanager:8081 clickhouse:8123 \
          qdrant:6333 vector-gateway:8686 \
          iceberg-rest-catalog:8181
.PHONY: port-forward
port-forward: ## Forward ALL pod UIs over the VPN, bound to the host Tailscale IP; with no Tailscale IP, to 127.0.0.1 (reach it with ssh -L). PF_ADDRESS=<ip> overrides. Ctrl-C stops all.
	@ADDR="$(PF_ADDRESS)"; \
	 [ -n "$$ADDR" ] || ADDR="$$(tailscale ip -4 2>/dev/null | head -1)"; \
	 [ -n "$$ADDR" ] || { ADDR=127.0.0.1; echo "  ⚠ no Tailscale IP (is tailscaled up?) — binding 127.0.0.1 only: ssh -L <port>:127.0.0.1:<port> from your workstation, or PF_ADDRESS=<a VPN address>"; }; \
	 echo "  Aletheia UIs — open these over the VPN (Ctrl-C stops all):"; \
	 for t in $(PF_UIS); do case $${t##*:} in 8443|55000) sch=https;; *) sch=http;; esac; printf "    %-22s %s://%s:%s\n" "$${t%%:*}" "$$sch" "$$ADDR" "$${t##*:}"; done; \
	 trap 'kill 0' EXIT; \
	 for t in $(PF_UIS); do \
	   $(KUBE) -n $(NS) port-forward --address "$$ADDR" svc/$${t%%:*} $${t##*:}:$${t##*:} >/dev/null & \
	 done; wait || true

##@ Verify & E2E

verify-deploy: ## Verify every pod is Ready after deploy.
	@echo "[verify] rollout status checks…"
	@$(KUBE) -n $(ROOK_NS) rollout status deploy/rook-ceph-rgw-soc-a --timeout=180s
	@$(call rolled_out,deploy/iceberg-rest-catalog,180s)
	@$(KUBE) -n $(NS) rollout status sts/iceberg-pg               --timeout=120s
	@$(call rolled_out,deploy/vector-gateway,180s) \
	  || { echo "  ✗ vector-gateway never became Ready. rollout status reports the symptom; the"; \
	       echo "    cause is in the pod log — a VRL compile error is printed there and nowhere else:"; \
	       echo "      kubectl -n $(NS) logs -l app=vector-gateway --tail=40 --prefix"; \
	       echo "      make vector-validate      # same compiler, offline, no cluster needed"; \
	       exit 1; }
	@$(call rolled_out,deploy/vector-intake,420s) \
	  || { echo "  ✗ vector-intake never became Ready — no customer listener is up. Its log:"; \
	       echo "      kubectl -n $(NS) logs -l app=vector-intake --tail=40 --prefix"; \
	       echo "      make vector-validate      # same compiler, offline, no cluster needed"; \
	       exit 1; }
	@KUBE="$(KUBE)" NS=$(NS) SITE_ENV='$(SITE_ENV)' bash scripts/intake-tls.sh check \
	  || { echo "  ✗ the intake's server certificate needs action (above): customers' TLS fails when it expires"; exit 1; }
	@$(call rolled_out,deploy/vector-sink,120s)
	@$(call rolled_out,deploy/clickhouse,180s)
	@$(KUBE) -n $(NS) rollout status sts/iris-postgres            --timeout=$(AI_ROLLOUT_TIMEOUT)
	@$(call rolled_out,deploy/dfir-iris,$(AI_ROLLOUT_TIMEOUT))
	@$(KUBE) -n $(NS) rollout status sts/qdrant                   --timeout=$(AI_ROLLOUT_TIMEOUT)
	@$(KUBE) -n $(NS) rollout status sts/knowledge-postgres       --timeout=120s
	@for lane in $(OLLAMA_LANES); do \
	   KUBECTL="$(KUBE)" scripts/ollama-lane-state.sh $(NS) $$lane $(AI_ROLLOUT_TIMEOUT) || exit $$?; \
	 done
	@$(call rolled_out,deploy/tora-agent,$(AI_ROLLOUT_TIMEOUT))
	@$(call rolled_out,deploy/vera-agent,$(AI_ROLLOUT_TIMEOUT))
	@$(call rolled_out,deploy/kira-agent,$(AI_ROLLOUT_TIMEOUT))
	@$(KUBE) -n $(NS) rollout status sts/flink-jobmanager         --timeout=180s
	@$(KUBE) -n $(NS) rollout status sts/flink-taskmanager        --timeout=180s
	@echo "[verify] all rollouts OK"
	@echo "[verify] consumer groups (is anything reading the bus?)"
	@python3 -B scripts/debug-dataflow.py --consumers \
	  || echo "   ↑ not fatal here — Flink jobs are submitted after verify-deploy; re-check with 'make debug-dataflow'"
	@f=$$(mktemp); { rc=0; AI_LAYOUT='$(AI_LAYOUT)' bash scripts/check-workloads-ready.sh 2>&1 || rc=$$?; echo "$$rc" > "$$f.rc"; } | tee "$$f"; \
	 rc=$$(cat "$$f.rc"); \
	 not=$$(grep -cE '^  ✗ .* did not become Ready within |^  ⚠ .* has NO live object' "$$f" || true); \
	 col=$$(grep -c '^  ✗ [^ ]*/deploy/s3-collector did not become Ready within ' "$$f" || true); \
	 rm -f "$$f" "$$f.rc"; \
	 if [ "$$rc" != 1 ] || [ "$$not" != 1 ] || [ "$$col" != 1 ]; then exit "$$rc"; fi; \
	 $(if $(filter deploy-all,$(MAKECMDGOALS)),echo "  $(s3_collector_deferred)",$(s3_collector_verdict))
	@echo "[verify] the tenants' declared facts (every file sound, read by a reader, and its validated copy)"
	@$(tenant_facts) status --check
	@echo "   Runtime checks need the Flink jobs live — after 'make deploy-flink-jobs' run"
	@echo "   'make smoke-test TENANT=<t> TOKEN_FILE=<file>', then 'make debug-dataflow TENANT=<t>' if a hop"
	@echo "   is empty. Full ordered runbook: make next-steps."

ollama-wait: ## Block until EVERY in-cluster Ollama lane is Ready (pod Ready ⟺ its init found every declared model in the host store; the pods download nothing). NON-FATAL + generous (OLLAMA_WAIT). Run before any LLM step so agents don't hit a lane that is still starting.
	@echo "[ollama] waiting up to $(OLLAMA_WAIT) for the model pulls of $(OLLAMA_LANES) (pod Ready ⟺ init pull complete)…"
	@for lane in $(OLLAMA_LANES); do \
	   KUBECTL="$(KUBE)" scripts/ollama-lane-state.sh $(NS) $$lane $(OLLAMA_WAIT) || true; \
	 done
	$(call kira_backup_lane_note)

OLLAMA_PULL_RUN = docker run --rm --entrypoint /bin/sh -e OLLAMA_MODELS=/models -v $(OLLAMA_STORE)/ollama-models:/models ollama/ollama:0.40.16
OLLAMA_PULL_P = ollama serve >/dev/null 2>&1 & for i in $$(seq 1 30); do ollama list >/dev/null 2>&1 && break; sleep 1; done; p() { n=$$(echo "$$1" | sed "s|^hf\.co/|huggingface.co/|"); echo "  pulling $$n"; ollama pull "$$n" || { echo "  ⟳ interrupted — clearing partial chunks and retrying once"; find /models/blobs -name "*-partial*" -delete 2>/dev/null; ollama pull "$$n"; } || { echo "  ✗ FAILED: $$n (models pulled before it are kept)"; case "$$n" in huggingface.co/*) echo "     401 here usually means it is NOT a HuggingFace repo: a model published to the OLLAMA registry is pulled as owner/name:tag with NO host prefix. Check the model page for the exact string.";; esac; return 1; }; l=$$(ollama list); case "$$l" in *"$$n"*) return 0;; esac; echo "  ✗ $$n: pull reported success but the store does not list it"; return 1; };

ollama-pull: ## Pre-pull the in-cluster ollama models into the host store with VISIBLE progress (via docker). LOCAL_EXTRA="m1 m2" / HEAVY_EXTRA="m3" seed CANDIDATE models before a teardown, so `make up` never downloads GB mid-run. Needed ONCE, and again only after `teardown-host-full` — the store is a hostPath, so `teardown-all` leaves its ~24GB on disk. A pull interrupted by the pods sharing that store is retried once and then VERIFIED against `ollama list`.
	@command -v docker >/dev/null 2>&1 || { echo "  ✗ docker not found — the ollama pods mount $(OLLAMA_STORE) via hostPath; pull the models there any way you like (host ollama / docker) then run: make up"; exit 1; }
	@echo "[ollama-pull] → $(OLLAMA_STORE)/ollama-models  (qwen2.5:7b-instruct-q4_K_M + bge-m3) — watch the % below:"
	$(OLLAMA_PULL_RUN) -c '$(OLLAMA_PULL_P) p qwen2.5:7b-instruct-q4_K_M && p bge-m3'
	@echo "[ollama-pull] → $(OLLAMA_STORE)/ollama-models  (qwen3:14b):"
	$(OLLAMA_PULL_RUN) -c '$(OLLAMA_PULL_P) p qwen3:14b'
	@if [ -n "$(LOCAL_EXTRA)" ]; then \
	   echo "[ollama-pull] → EXTRA for the local card: $(LOCAL_EXTRA)"; \
	   $(OLLAMA_PULL_RUN) -c '$(OLLAMA_PULL_P) for m in $(LOCAL_EXTRA); do p "$$m" || exit 1; done'; \
	 fi
	@if [ -n "$(HEAVY_EXTRA)" ]; then \
	   echo "[ollama-pull] → EXTRA for the heavy card: $(HEAVY_EXTRA)"; \
	   $(OLLAMA_PULL_RUN) -c '$(OLLAMA_PULL_P) for m in $(HEAVY_EXTRA); do p "$$m" || exit 1; done'; \
	 fi
	@echo "  ✅ models in $(OLLAMA_STORE)/ollama-models — ONE store, both cards (hostPath → survives teardown-all)."
	@echo "  LOCAL_EXTRA and HEAVY_EXTRA now differ only in INTENT: the blobs land in the same place, and"
	@echo "  which lane actually loads a model is its agent's env, not where the file lives."
	@echo "  Candidate models are pulled HERE, before a teardown — a model missing at make-up time is a"
	@echo "  multi-GB download inside the bring-up, which is what makes a run look hung. Whitelist it in"
	@echo "  llm-model-whitelist-cm.yaml too, or the router refuses it however well it is seeded."
	@echo "  A HuggingFace tag is rewritten hf.co/… → huggingface.co/… before the pull (this ollama"
	@echo "  refuses the cross-host auth redirect the short form triggers), and that REWRITTEN name is"
	@echo "  what the store and the whitelist must both carry — check with: ollama list"
	$(call kira_backup_lane_note)

basalt-pull: ## Pre-download Qwen4-35B-A3B-NVFP4.basalt (32 GiB) into $(OLLAMA_STORE)/basalt-models (hostPath on NVMe → survives teardown-all); installed only when its SHA-256 matches BASALT_SHA256 [BASALT_HF_REVISION=<commit>].
	@OLLAMA_STORE='$(OLLAMA_STORE)' bash scripts/basalt-pull.sh

ollama-status: ## Quick: every in-cluster Ollama lane of the AI layout (pulled/loaded/readiness), and Kira's backup lane llm-backup where k8s/00-base/site.env declares one.
	@store="$${OLLAMA_STORE:-/var/lib/aletheia}"; \
	 for d in $(OLLAMA_LANES); do \
	   echo "── $$d ($$($(KUBE) -n $(NS) get pod -l app=$$d -o jsonpath='{.items[0].status.phase}' 2>/dev/null)) ──"; \
	   echo "  pulled (disk):"; \
	   if ! { $(KUBE) -n $(NS) exec deploy/$$d -c ollama -- ollama list 2>/dev/null | sed 's/^/    /' || $(KUBE) -n $(NS) exec deploy/$$d -c basalt -- curl -fsS http://127.0.0.1:11434/v1/models 2>/dev/null | sed 's/^/    /'; }; then \
	     if ! $(KUBE) -n $(NS) get deploy/$$d >/dev/null 2>&1; then \
	       cached=""; \
	       if [ -d "$$store/ollama-models/manifests" ]; then \
	         cached=$$({ find "$$store/ollama-models/manifests" -type f 2>/dev/null || sudo -n find "$$store/ollama-models/manifests" -type f 2>/dev/null || true; } | sed -E 's|.*/manifests/([^/]+)/([^/]+)/([^/]+)/([^/]+)$$|\1/\2/\3:\4|; s|^registry\.ollama\.ai/library/||' | sort -u | paste -sd ', ' -); \
	       elif sudo -n test -d "$$store/ollama-models/manifests" 2>/dev/null; then \
	         cached=$$(sudo -n find "$$store/ollama-models/manifests" -type f 2>/dev/null | sed -E 's|.*/manifests/([^/]+)/([^/]+)/([^/]+)/([^/]+)$$|\1/\2/\3:\4|; s|^registry\.ollama\.ai/library/||' | sort -u | paste -sd ', ' - || true); \
	       fi; \
	       echo "    (not deployed / torn down — shared host store $$store/ollama-models holds: $${cached:-none readable without sudo})"; \
	     else \
	       echo "    (not reachable — still initializing / pulling)"; \
	     fi; \
	   fi; \
	   echo "  loaded (VRAM):"; $(KUBE) -n $(NS) exec deploy/$$d -c ollama -- ollama ps 2>/dev/null | sed 's/^/    /' || true; \
	 done
	@$(call llm_backup_url); \
	 if [ -z "$$url" ]; then \
	   echo "── llm-backup: not declared (no LLM_BACKUP_URL in $(SITE_ENV)) — Kira has no backup lane ──"; \
	 else \
	   echo "── llm-backup (declared in $(SITE_ENV); Kira's backup lane, probed from its pod) ──"; \
	   $(KUBE) -n $(NS) exec deploy/kira-agent -c kira -- python -c \
	     'import os,httpx;wants=[m for m in dict.fromkeys((os.environ.get("REASONING_MODEL",""),os.environ.get("FALLBACK_MODEL",""))) if m];ms=[m["name"] for m in httpx.get(os.environ["FALLBACK_OLLAMA_URL"]+"/api/tags",timeout=8).json().get("models",[])];print("  reachable · "+(", ".join(ms) or "(no model pulled)"));missing=[w for w in wants if not any(m==w or m.replace(":latest","")==w for m in ms)];print("  ✓ serves "+(", ".join(wants) or "backup lane")) if not missing else [print("  ⚠ MODEL MISSING — Kira asks for \""+w+"\", which this lane does NOT serve. Every plan call 404s, the breaker opens, and Kira reports fallback=open EXACTLY as if the host were unreachable. Fix on that host:  ollama pull "+w) for w in missing]' \
	     2>/dev/null || { \
	     if ! $(KUBE) -n $(NS) get deploy/kira-agent >/dev/null 2>&1; then \
	       echo "  ℹ deploy/kira-agent is not deployed (e.g. after teardown-all) — probing directly from host:"; \
	       $(site_env) --llm-backup-probe $(K8S_DIR)/06-ai/kira-agent-deployment.yaml || true; \
	     else \
	       echo "  ⚠ UNREACHABLE — declared, and Kira cannot reach it: a plan whose local lane fails has"; \
	       echo "    no failover (KIRA_STALL stage=plan breakers=local=open,fallback=open)."; \
	       echo "    check: the backend serves on the declared address · Kira's egress permits it · what was rendered:"; \
	       echo "      $(KUBE) -n $(NS) get service llm-backup; $(KUBE) -n $(NS) get endpointslice -l kubernetes.io/service-name=llm-backup"; \
	     fi; }; \
	 fi

.PHONY: model-egress-open model-egress-close model-egress-status
model-egress-open: ## Open TCP 443 to public addresses for ONE model lane, for a small ad-hoc download: LANE=ollama-local|ollama-heavy (no default). The policy is rendered at run time, not in git; lane status warns while it is open. Big models: make ollama-pull / make basalt-pull on the host.
	@KUBECTL="$(KUBE)" NS="$(NS)" bash scripts/model-egress.sh open "$(LANE)"
model-egress-close: ## Close every model lane's download switch (deletes each policy model-egress-open created); succeeds when nothing is open.
	@KUBECTL="$(KUBE)" NS="$(NS)" bash scripts/model-egress.sh close
model-egress-status: ## Whether each model lane's download switch is open and since when; UNKNOWN (exit 2) when the cluster cannot be read.
	@KUBECTL="$(KUBE)" NS="$(NS)" bash scripts/model-egress.sh status

wazuh-verify-collection: ## Read back one Wazuh endpoint: did its history AND its live stream both arrive, with no hole between? HOST=<substr of the agent's hostname> [EXPECT_OLDEST='<channel>=YYYY-MM-DD,…'] [EXPECT_COUNT='<channel>=<n>,…'] (the endpoint's own numbers, from Get-WinEvent -ListLog) [CHANNELS=] [FRESH_MIN=30] [MAX_GAP_DAYS=0]. SINCE=15m EXPECT_TENANT=<t> checks, before a history replay, that the agent's events already land in that tenant. FAIL and UNMEASURABLE are printed results (exit 0); STRICT=1 makes them non-zero; a failed read exits 2.
	@rc=0; NS=$(NS) HOST='$(HOST)' EXPECT_OLDEST='$(EXPECT_OLDEST)' EXPECT_COUNT='$(EXPECT_COUNT)' \
	  $(if $(CHANNELS),CHANNELS='$(CHANNELS)',) $(if $(FIXTURE),FIXTURE='$(FIXTURE)',) \
	  $(if $(SINCE),SINCE='$(SINCE)',) $(if $(EXPECT_TENANT),EXPECT_TENANT='$(EXPECT_TENANT)',) \
	  FRESH_MIN=$(or $(FRESH_MIN),30) MAX_GAP_DAYS=$(or $(MAX_GAP_DAYS),0) \
	  bash scripts/wazuh-verify-collection.sh || rc=$$?; \
	 case $$rc in 0) ;; 3|4) [ -z "$(STRICT)" ] || exit $$rc ;; *) exit $$rc ;; esac

##@ Agents, cases & ops

agent-status: ## Per-case AI completion report: COMPLETE / PARTIAL / STALLED / NOT-STARTED for recent cases. CASES=N.
	@NS=$(NS) CASES=$(or $(CASES),15) bash scripts/agent-status.sh

agent-stats: export AGENT_STATS_JSON = $(SNAPSHOT)
agent-stats: export AGENT_STATS_EPOCH = $(EPOCH)
agent-stats: ## AI-agent performance; SNAPSHOT=1 EPOCH=<store-lifetime-label> emits a JSON case cohort for comparison.
	@NS=$(NS) bash scripts/agent-stats.sh

.PHONY: alert-stats
alert-stats: ## The alert table: per tenant, the alerts of the last DAYS (default 1) and what became of them, arrival-to-case time, and every alert held for an IRIS retry with its tries and last error. TENANT=<id>[,<id>…] [DAYS=1]. rc 2 = no TENANT, or the table did not answer.
	@test -n "$(TENANT)" || { echo "  set TENANT=<id>[,<id>…]: the tenants whose alerts to read (make tenant-list)"; exit 2; }
	@NS=$(NS) TENANT='$(TENANT)' DAYS=$(or $(DAYS),1) bash scripts/alert-stats.sh

case-summary: ## Read ONE case as IRIS holds it — Summary tab, what a [CAMPAIGN] merged (members + whether each shares the stated pivot), and every agent note. CASE=<iris id>. How a human checks that the case's conclusion follows from what the agents wrote.
	$(if $(CASE),,$(error CASE is required — pass it as a VARIABLE, not a goal: make case-summary CASE=$(or $(firstword $(filter-out case-summary,$(MAKECMDGOALS))),163)))
	@$(KUBE) -n $(NS) exec -i deploy/cep-iris-bridge -- env CASE='$(CASE)' python - < scripts/show-case.py

case-replay: ## Replay every AI step on one case in order, and say whether the trail is WHOLE (gaps / altered records). CASE=<iris id> HOURS=n. A broken trail (3) and UNMEASURED (4) are VERDICTS — spoken, rc 0; STRICT=1 propagates them. A failed read is a fault (rc 2).
	@[[ '$(CASE)' =~ ^[0-9]+$$ ]] || { echo "  ⛔ CASE=<iris case id, digits> is required — pass it as a VARIABLE, not a goal: make case-replay CASE=$(or $(firstword $(filter-out case-replay,$(MAKECMDGOALS))),163)"; exit 2; }; \
	 [[ '$(or $(HOURS),168)' =~ ^[0-9]+$$ ]] || { echo "  ⛔ HOURS='$(HOURS)' is not a whole number of hours — e.g. HOURS=336 for two weeks"; exit 2; }
	@rc=0; $(KUBE) -n $(NS) exec -i deploy/cep-iris-bridge -- env CASE="$(CASE)" HOURS="$(or $(HOURS),168)" python - < scripts/case-replay.py || rc=$$?; \
	 case $$rc in \
	   0) ;; \
	   3) echo "  ── verdict: the trail is BROKEN (exit 3). The steps above name the gap or the altered record."; \
	      [ -z "$(STRICT)" ] || exit 3 ;; \
	   4) echo "  ── verdict: UNMEASURED (exit 4). Nothing was checked, which is not the same as nothing being wrong."; \
	      [ -z "$(STRICT)" ] || exit 4 ;; \
	   64) echo "  ⛔ CASE is required. Pass it as a VARIABLE: make case-replay CASE=163"; exit 2 ;; \
	   2) echo "  ── the query itself failed (exit 2) — this one IS a fault, not a verdict."; exit 2 ;; \
	   *) exit $$rc ;; \
	 esac

reconcile: ## Force the bridge to re-drive every unfinished case now (waits for the bridge to be Ready — the loop also runs every BRIDGE_RECONCILE_SECS on its own).
	@$(KUBE) -n $(NS) rollout status deploy/cep-iris-bridge --timeout=180s
	@echo "[reconcile] driving unfinished cases (can take minutes — re-drives up to BRIDGE_RECONCILE_CASES synchronously)…"
	@$(KUBE) -n $(NS) exec deploy/cep-iris-bridge -- python -c \
	  'import httpx; print("  reconciled:", httpx.post("http://localhost:8080/reconcile", timeout=900).json())'

##@ Bulk log push & PVC rescue

push-raw-logs: ## Push a directory of logs into the intake's syslog listener under ONE source's key, each line once, as the file holds it: every file under DIR, the oldest first; gzip/bzip2/xz (rotated logs) decompressed by content, a Splunk CSV's `_raw` as RFC 5424, binary files named and not sent: DIR=<dir> TENANT=<tenant> KEY_FILE=<file holding the source's alsk_ key, outside the repository> HOST=<the cluster host's address> [PORT=30514] [ONLY='<glob> …'] [RATE=4000] [LIMIT=<lines per file>] [DRY=1], or RESUME=<run record> KEY_FILE=<file>. The key, not the port, puts the lines in the tenant; TENANT names it in the run record.
	@test -z "$(SRC)" || { echo "  SRC= is DIR= now (one directory, read whole): make push-raw-logs DIR=$(SRC) TENANT=<tenant> KEY_FILE=<file> HOST=<address>"; exit 2; }
	@test -n "$(RESUME)" || { test -n "$(DIR)" && test -n "$(TENANT)"; } || { \
	  echo "  set DIR=<directory of logs> TENANT=<the tenant the key was issued for> KEY_FILE=<file holding the key>"; exit 2; }
	@test -n "$(KEY_FILE)$(DRY)" || { echo "  set KEY_FILE=<a file outside the repository holding the alsk_ key make tenant-credential-issue printed for this source>"; exit 2; }
	@test -n "$(HOST)$(DRY)$(RESUME)" || { echo "  set HOST=<the cluster host's address>: from a Tailscale peer, its 100.x address (the intake's NodePort 30514)"; exit 2; }
	@python3 -B scripts/push-raw-logs.py $(if $(RESUME),--resume '$(RESUME)',--dir '$(DIR)' --tenant '$(TENANT)') \
	  $(if $(KEY_FILE),--key-file '$(KEY_FILE)',) $(if $(HOST),--host '$(HOST)',) $(if $(PORT),--port '$(PORT)',) \
	  --rate '$(or $(RATE),4000)' $(if $(LIMIT),--limit '$(LIMIT)',) \
	  $(foreach g,$(ONLY),--only '$(g)') $(if $(DRY),--dry-run,)

clean-pvc: ## DANGEROUS: nullify PVC + PV finalizers to force-remove stuck volumes.
	$(call list_destroy,PVCs in '$(NS)' — local-path data GONE FROM DISK,$(KUBE) -n $(NS) get pvc --no-headers)
	$(call confirm_destroy,$(NS),every PVC listed above)
	@for pvc in $$($(KUBE) -n $(NS) get pvc -o name 2>/dev/null); do \
	  echo "  patch $$pvc"; \
	  $(KUBE) -n $(NS) patch $$pvc --type=merge -p '{"metadata":{"finalizers":null}}' 2>/dev/null || true; \
	  $(KUBE) -n $(NS) delete $$pvc --wait=false 2>/dev/null || true; \
	done
	@for pv in $$($(KUBE) get pv -o jsonpath="{.items[?(@.spec.claimRef.namespace==\"$(NS)\")].metadata.name}" 2>/dev/null); do \
	  echo "  patch PV $$pv"; \
	  $(KUBE) patch pv $$pv --type=merge -p '{"metadata":{"finalizers":null}}' 2>/dev/null || true; \
	  $(KUBE) delete pv $$pv --wait=false 2>/dev/null || true; \
	done
	@echo "[clean-pvc] DONE — verify with: ls /var/lib/rancher/k3s/storage/"

clean-pvc-app: ## Scoped: clean-pvc-app APP=clickhouse [NS=aletheia]
	@test -n "$(APP)" || (echo "set APP=<label-selector>"; exit 2)
	$(call list_destroy,PVCs matching app=$(APP) — local-path data GONE FROM DISK,$(KUBE) -n $${NS:-$(NS)} get pvc -l app=$(APP) --no-headers)
	$(call confirm_destroy,$(APP),every PVC listed above)
	$(KUBE) -n $${NS:-$(NS)} get pvc -l app=$(APP) -o name | while read pvc; do \
	  echo "patching $$pvc"; \
	  $(KUBE) -n $${NS:-$(NS)} patch $$pvc --type=merge -p '{"metadata":{"finalizers":null}}' 2>/dev/null || true; \
	  $(KUBE) -n $${NS:-$(NS)} delete $$pvc --wait=false 2>/dev/null || true; \
	done

IMAGES := aletheia-soc/agents:v0.1.0 \
          aletheia-soc/python-tools:v0.1.0 \
          aletheia-soc/iceberg-rest-catalog:1.10.1 \
          aletheia-soc/tls-toolbox:1.34.13 \
          aletheia-soc/dfir-iris:v2.4.29 \
          $(if $(filter dual-basalt,$(AI_LAYOUT)),aletheia-soc/basalt:v0.7.1)

##@ Build, images & lifecycle

define vendor_build
	@ctx=$$(find $(2) -type f | sort | xargs cat | { sha1sum 2>/dev/null || shasum; } | cut -c1-16); \
	 have=$$(docker image inspect $(1) --format '{{index .Config.Labels "aletheia.ctx"}}' 2>/dev/null || true); \
	 if [ "$$ctx" = "$$have" ]; then \
	   echo "[build] $(1) — context unchanged ($$ctx); not touching the registry"; \
	 else \
	   echo "[build] $(1) — context $${have:-none} → $$ctx, rebuilding"; \
	   docker build --label aletheia.ctx=$$ctx -t $(1) $(2)/; \
	 fi
endef

build-agents: ## Build python agents + tools + iceberg-rest catalog + tls-toolbox + dfir-iris images. Removes the images a rebuild displaced (ours only) and holds the build cache to BUILD_CACHE_KEEP (default 20GB).
	python3 scripts/gen-lake-schema.py
	@for t in $(IMAGES); do docker image inspect -f '{{.Id}}' "$$t" 2>/dev/null || true; done > .build-prev-ids
	@rm -f .code-sha.building
	cd python && docker build --build-arg CODE_SHA=$$([ -s ../.code-sha.building ] || python3 ../scripts/code-sha.py > ../.code-sha.building; cat ../.code-sha.building) \
	  -t aletheia-soc/agents:v0.1.0 .
	@[ -s .code-sha.building ] || { echo "  ✗ [build] scripts/code-sha.py gave no digest: the agents image carries no stamp and python-tools was not built. Run it alone to see why: python3 scripts/code-sha.py"; exit 1; }
	cd python && docker build --build-arg CODE_SHA=$$([ -s ../.code-sha.building ] || python3 ../scripts/code-sha.py > ../.code-sha.building; cat ../.code-sha.building) \
	  -t aletheia-soc/python-tools:v0.1.0 .
	@s=$$(cat .code-sha.building); a=$$(python3 scripts/code-sha.py 2>/dev/null || true); [ "$$a" = "$$s" ] || { rm -f .code-sha.building; \
	   echo "  ✗ [build] the tree moved during the build: python/ gives digest $${a:-none} now and gave $$s when the first image was built, so an image may carry code its stamp does not name. Nothing is recorded: .code-sha.built and .content-baseline.built still name the previous build. Build again: make build-agents (do not run make load-images before it passes)"; exit 1; }
	@mv .code-sha.building .code-sha.built
	@echo "  [build] agents + python-tools carry CODE_SHA=$$(cat .code-sha.built)"
	@if c=$$($(content_tree_hash) 2>/dev/null) && [ -n "$$c" ]; then printf '%s\n' "$$c" > .content-baseline.built; \
	   echo "  [build] and content baseline $$c"; \
	 else rm -f .content-baseline.built; \
	   echo "  ⚠ [build] the content hash of this checkout could not be computed on this host (it needs python3 with PyYAML): no .content-baseline.built is kept, so make verify-running-code compares the pods with each other only"; fi
	$(call vendor_build,aletheia-soc/iceberg-rest-catalog:1.10.1,docker/iceberg-rest-catalog)
	$(call vendor_build,aletheia-soc/tls-toolbox:1.34.13,docker/tls-toolbox)
	$(call vendor_build,aletheia-soc/dfir-iris:v2.4.29,docker/dfir-iris)
	$(if $(filter dual-basalt,$(AI_LAYOUT)),$(call vendor_build,aletheia-soc/basalt:v0.7.1,docker/basalt),@:)
	@n=0; for id in $$(cat .build-prev-ids 2>/dev/null); do \
	   if [ "$$(docker image inspect -f '{{len .RepoTags}}' "$$id" 2>/dev/null)" = 0 ]; then \
	     if docker rmi "$$id" >/dev/null 2>&1; then n=$$((n + 1)); \
	     else echo "  ⚠ [build] $$id was displaced and not removed — a container may still use it"; fi; \
	   fi; \
	 done; rm -f .build-prev-ids; echo "  [build] removed $$n image(s) this build displaced"
	@docker builder prune -f --reserved-space $(or $(BUILD_CACHE_KEEP),20GB) >/dev/null 2>&1 \
	   || docker builder prune -f --keep-storage $(or $(BUILD_CACHE_KEEP),20GB) >/dev/null 2>&1 \
	   || echo "  ⚠ [build] the build cache was not pruned: docker builder prune refused --reserved-space and --keep-storage"

require-sudo: ## Warm the sudo credential BEFORE anything long runs — importing into k3s needs root.
	@if sudo -n true 2>/dev/null; then \
	   echo "  [sudo] credential already cached — no prompt needed"; \
	 else \
	   echo "  [sudo] k3s containerd is root-owned, so importing images needs sudo."; \
	   echo "         Asking now, before the builds, so a long build cannot be thrown away by a"; \
	   echo "         password prompt that arrives inside a pipe and cannot be answered."; \
	   sudo -v || { \
	     echo ""; \
	     echo "  ❌ could not obtain sudo. Either:"; \
	     echo "     • run 'sudo -v' yourself first, then re-run this target, or"; \
	     echo "     • grant NOPASSWD for the import only, e.g. in /etc/sudoers.d/aletheia-k3s:"; \
	     echo "         $$(id -un) ALL=(root) NOPASSWD: /usr/local/bin/k3s ctr images import *"; \
	     exit 1; }; \
	 fi

CONTENT_SECRET := aletheia-content
content_tree_hash = PYTHONPATH=python python3 -c 'from agents import content; print(content.content_hash(content.read_source()))'
content_running = cfail=0; cmute=0; cseen=""; \
  cwant=$$($(content_tree_hash) 2>/dev/null) || cwant=""; cbuilt=$$(cat .content-baseline.built 2>/dev/null || true); \
  cdeps=$$($(KUBE) -n $(NS) get deploy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.template.spec.volumes[*].secret.secretName}{"\n"}{end}' \
           | awk -v cm=$(CONTENT_SECRET) '{for (i = 2; i <= NF; i++) if ($$i == cm) print $$1}' | sort -u) \
    || { echo "  ✗ could not list the deployments that mount secret/$(CONTENT_SECRET): no content was compared"; exit 2; }; \
  echo ""; \
  echo "  this checkout's content : $${cwant:-could not be computed on this host (it needs python3 with PyYAML), so the pods are compared with each other only}"; \
  for d in $$cdeps; do \
    if got=$$($(KUBE) -n $(NS) exec deploy/$$d -- cat /app/CONTENT_BASELINE 2>/dev/null); then \
      got=$$(printf '%s' "$$got" | tr -d '\r\n'); \
    else \
      got=""; \
    fi; \
    if [ -z "$$got" ]; then \
      echo "  ⚠  $$d  mounts $(CONTENT_SECRET) and gave no /app/CONTENT_BASELINE: no ready pod, or an image built before the content bundle"; \
      cmute=$$((cmute+1)); continue; \
    fi; \
    cseen="$$cseen $$got"; \
    if [ -z "$$cwant" ] || [ "$$got" = "$$cwant" ]; then echo "  ✅ $$d  content $$got"; \
    elif [ -n "$$cbuilt" ] && [ "$$got" = "$$cbuilt" ]; then echo "  ✗  $$d  content $$got  ← the last build on this host, not this checkout's content"; \
    else echo "  ✗  $$d  content $$got  ← NOT this checkout's content"; fi; \
  done; \
  cn=$$(printf '%s\n' $$cseen | sort -u | grep -c . || true); \
  if [ -z "$$cdeps" ]; then \
    echo "  ⚠ no deployment mounts secret/$(CONTENT_SECRET), so no content was compared. That is NOT a pass: the manifests applied here predate the content bundle (make deploy-all)."; cfail=2; \
  elif [ "$$cn" -gt 1 ]; then \
    echo "  ✗ the workloads that load the investigation content carry $$cn DIFFERENT content baselines: two images are in service, whatever their CODE_SHA says. make build-agents && make load-images && make deploy-all"; cfail=1; \
  elif [ "$$cmute" -gt 0 ]; then \
    echo "  ✗ $$cmute workload(s) that load the investigation content gave no baseline: which content they run is UNKNOWN"; cfail=2; \
  elif [ -n "$$cwant" ] && [ "$$(printf '%s\n' $$cseen | sort -u)" != "$$cwant" ]; then \
    if [ -n "$$cbuilt" ] && [ "$$(printf '%s\n' $$cseen | sort -u)" = "$$cbuilt" ]; then \
      echo "  ⚠ every content-loading workload carries the content of the last build on this host ($$cbuilt), which is not this checkout's: the content changed after that build. Not a deploy failure. To run this checkout's content: make build-agents && make load-images && make deploy-all"; \
    else \
      echo "  ✗ every content-loading workload carries one content baseline, NEITHER this checkout's NOR the last build's on this host ($${cbuilt:-none recorded: make build-agents writes .content-baseline.built}): the image of that build never reached these pods, or the build ran somewhere else. make build-agents && make load-images && make deploy-all"; cfail=1; \
    fi; \
  elif [ -n "$$cwant" ]; then \
    echo "  all $$(printf '%s\n' $$cdeps | grep -c .) content-loading workload(s) carry this checkout's content."; \
  else \
    echo "  all $$(printf '%s\n' $$cdeps | grep -c .) content-loading workload(s) carry one content baseline."; \
  fi

bridge_health = $(KUBE) -n $(NS) exec deploy/cep-iris-bridge -- python -c 'import json, urllib.request as u; h = json.load(u.urlopen("http://127.0.0.1:8080/health", timeout=5)); w = h.get("build_wait"); f = h.get("stamp_failed"); print("BRIDGE build_wait=%s stamp_failed=%s reason=%s" % ("absent" if not isinstance(w, str) else "waits" if w else "none", f if type(f) is int else "absent", " ".join(str(w if isinstance(w, str) and w else h.get("stamp_error") or "").split())))'
BRIDGE_REREAD_GAP := 10
bridge_consuming = wfail=0; $(ask_fns) echo ""; \
  if ! pair_try 2 $(KUBE) -n $(NS) get deploy cep-iris-bridge --ignore-not-found -o name; then \
    echo "  ✗ whether deploy/cep-iris-bridge exists could NOT be asked (asked twice, $(PAIR_ASK_GAP)s apart): whether the bridge consumes is UNKNOWN. kubectl says: $${err:-nothing on stderr}"; wfail=2; \
  elif [ -z "$$v" ]; then \
    echo "  ✗ no deploy/cep-iris-bridge in namespace $(NS): nothing turns an alert into a case. make deploy-hunts creates it, after iris-mcp"; wfail=2; \
  else bu=0; bn=0; bh=""; bg=0; while :; do [ "$$bg" = 0 ] || sleep "$$bg"; \
      pair_once $(bridge_health) || true; bh=$$(printf '%s\n' "$$v" | grep '^BRIDGE build_wait=' | tail -1 || true); \
      case "$$bh" in \
        ("") bu=$$((bu + 1)); bg=$(PAIR_ASK_GAP); [ -n "$$err" ] || err=$$(printf '%s\n' "$$v" | grep . | tail -1 || true); [ "$$bu" -lt 3 ] || break;; \
        ("BRIDGE build_wait=waits "*) bn=$$((bn + 1)); bg=$(BRIDGE_REREAD_GAP); [ "$$bn" -lt 3 ] || break;; \
        (*) break;; esac; done; \
    case "$$bh" in \
      ("BRIDGE build_wait=none "*) \
        bs=""; bk=0; while :; do bk=$$((bk + 1)); pair_once $(iris_mcp_store) || true; \
          bs=$$(printf '%s\n' "$$v" | grep '^CASE_STATE ready=[01] ' | tail -1 || true); [ -z "$$bs" ] || break; \
          [ -n "$$err" ] || err=$$(printf '%s\n' "$$v" | grep . | tail -1 || true); [ "$$bk" -lt 3 ] || break; sleep $(PAIR_ASK_GAP); done; \
        case "$$bs" in \
          ("CASE_STATE ready=1 "*) \
            case "$$bh" in \
              ("BRIDGE build_wait=none stamp_failed=0 "*) echo "  ✅ cep-iris-bridge consumes: its /health reports an empty build_wait and no stamp failure, and iris-mcp takes a stamped decision";; \
              (*) echo "  ✅ cep-iris-bridge consumes: its /health reports an empty build_wait, and iris-mcp takes a stamped decision"; \
                echo "  ⚠ and it counted stamp failures since its start ($$bh): read stamp_error on its /health";; esac; \
            echo "  ✓ iris-mcp: $$bs";; \
          ("CASE_STATE ready=0 "*) echo "  ✗ cep-iris-bridge takes NO alert past its next one: its build_wait is empty, but iris-mcp, which writes its decisions, does not take a stamped decision, so the bridge pauses on its next alert and alerts wait in Kafka. iris-mcp says: $$bs. make bridge-resync restarts iris-mcp once, asks it again and names the step that fits the reason"; wfail=1;; \
          (*) echo "  ✗ whether iris-mcp takes a stamped decision could NOT be asked (asked 3 times, $(PAIR_ASK_GAP)s apart): the bridge's build_wait is empty, and whether it consumes is UNKNOWN. The last line kubectl or the pod gave: $${err:-none}"; wfail=2;; \
        esac;; \
      ("BRIDGE build_wait=waits "*) \
        bi=""; bb=""; if pair_once $(KUBE) -n $(NS) exec deploy/iris-mcp -- cat /app/CODE_SHA; then bi=$$(printf '%s' "$$v" | tr -d '\r\n'); fi; \
        if pair_once $(KUBE) -n $(NS) exec deploy/cep-iris-bridge -- cat /app/CODE_SHA; then bb=$$(printf '%s' "$$v" | tr -d '\r\n'); fi; \
        if [ -n "$$bi" ] && [ "$$bi" = "$$bb" ]; then bw="Both pods run build $$bi, so make bridge-resync would change nothing: read what the bridge heard from iris-mcp, and why its ask failed, in its own lines: kubectl -n $(NS) logs deploy/cep-iris-bridge | grep -E 'ONE_BUILD_WAIT|\[mcp\] call iris.case_state_ready FAILED' | tail -3"; \
        else bw="make bridge-resync brings the two onto one build, iris-mcp first"; fi; \
        echo "  ✗ cep-iris-bridge takes NO alert: it said 3 times, $(BRIDGE_REREAD_GAP)s or more apart, that it waits for iris-mcp to report the build the bridge runs. It says: $$(printf '%s' "$$bh" | sed 's/^.*stamp_failed=[^ ]* reason=//'). $$bw"; wfail=1;; \
      ("BRIDGE build_wait=absent "*) echo "  ✗ the /health of cep-iris-bridge has no build_wait: this build of the bridge cannot say whether it waits for the build iris-mcp runs, so whether it consumes is UNKNOWN (an image from before that field: make build-agents && make load-images && make deploy-all)"; wfail=2;; \
      (*) echo "  ✗ cep-iris-bridge could NOT be asked for its /health (asked 3 times, $(PAIR_ASK_GAP)s apart): whether it consumes is UNKNOWN. kubectl says: $${err:-nothing on stderr}"; wfail=2;; \
    esac; fi

verify-running-code: ## Ask every running pod WHICH BUILD of our python code it carries, and compare against this checkout; then ask every workload that loads the investigation content which content baseline its image carries, and compare those with each other, with this checkout's and with the last build's; then ask the bridge whether it consumes (`build_wait` of its /health). The answer to "is my fix actually deployed". A deploy gate: a pod on other code, two content baselines in service, content that is neither this checkout's nor the last build's, or a bridge that waits for iris-mcp's build, exits 1; a pod that could not be asked, a bridge whose /health has no `build_wait`, or nothing to ask, exits 2.
	@want=$$(python3 scripts/code-sha.py); \
	 built=$$(cat .code-sha.built 2>/dev/null || true); \
	 echo "  this checkout : $$want"; \
	 [ -n "$$built" ] && [ "$$built" != "$$want" ] && \
	   echo "  last build    : $$built  ← the tree has CHANGED since it was built"; \
	 bad=0; seen=0; moved=0; mute=""; \
	 stamped=$$({ grep -A1 -e '--build-arg CODE_SHA=' $(firstword $(MAKEFILE_LIST)) || true; } \
	            | { grep -oE '\-t +[A-Za-z0-9./_-]+' || true; } | sed 's/^-t *//; s/:.*$$//' | sort -u); \
	 if [ -z "$$stamped" ]; then \
	   echo "  ⚠ no build in this Makefile passes --build-arg CODE_SHA=, so nothing carries the"; \
	   echo "    stamp and this check has no subject. That is NOT a pass."; \
	   exit 2; \
	 fi; \
	 pat=$$(printf '%s' "$$stamped" | tr '\n' '|' | sed 's/|$$$$//'); \
	 echo "  stamped images : $$(printf '%s' "$$stamped" | tr '\n' ' ')"; \
	 deps=$$($(KUBE) -n $(NS) get deploy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.template.spec.containers[*].image}{"\n"}{end}') \
	   || { echo "  ✗ could not list the deployments in namespace $(NS) — no build was compared"; exit 2; }; \
	 for d in $$(printf '%s\n' "$$deps" | awk -v p="$$pat" '$$0 ~ p {print $$1}' | sort -u); do \
	   if got=$$($(KUBE) -n $(NS) exec deploy/$$d -- cat /app/CODE_SHA 2>/dev/null); then \
	     got=$$(printf '%s' "$$got" | tr -d '\r\n'); \
	   else \
	     got=""; \
	   fi; \
	   if [ -z "$$got" ]; then \
	     echo "  ⚠  $$d  runs our image and could not be asked — no ready pod, or a container"; \
	     echo "        without the stamp. Its build is UNKNOWN, which is not the same as current."; \
	     mute="$$mute $$d"; continue; \
	   fi; \
	   seen=$$((seen+1)); \
	   if [ "$$got" = "$$want" ]; then echo "  ✅ $$d  $$got"; \
	   elif [ "$$got" = "unstamped" ]; then echo "  ⚠  $$d  built before the stamp existed — rebuild to find out"; bad=$$((bad+1)); \
	   elif [ -n "$$built" ] && [ "$$got" = "$$built" ]; then echo "  ✗  $$d  $$got  ← the last build on this host, older than this checkout"; moved=$$((moved+1)); bad=$$((bad+1)); \
	   else echo "  ✗  $$d  $$got  ← NOT this code"; bad=$$((bad+1)); fi; \
	 done; \
	 $(content_running); \
	 $(bridge_consuming); \
	 if [ -n "$$mute" ]; then \
	   echo ""; \
	   echo "  could not be asked:$$mute"; \
	   echo "  A deployment on our image with no reachable pod is an UNKNOWN build, not a passing"; \
	   echo "  one — and NOT the same fault as a pod running other code, so it is counted apart:"; \
	   echo "  the image may well have arrived and the pod simply not be up. Run 'make debug-all'."; \
	   exit 2; \
	 fi; \
	 if [ $$seen -eq 0 ]; then \
	   echo "  ⚠ no pod carried /app/CODE_SHA. Either nothing runs our image, or every image"; \
	   echo "    predates the stamp. This is NOT a pass — 'make build-agents load-images' first."; \
	   exit 2; \
	 fi; \
	 if [ $$bad -gt 0 ]; then \
	   echo ""; \
	   echo "  $$bad workload(s) are NOT running this checkout."; \
	   if [ $$moved -gt 0 ]; then \
	     age=$$(python3 -c 'import os,sys,time; print(round((time.time()-os.path.getmtime(sys.argv[1]))/3600, 1))' .code-sha.built); \
	     echo "  $$moved of them carry the last build made on this host ($$built, $$age h ago), so"; \
	     echo "  the import and the rollout worked; the source changed after that build. A deploy does"; \
	     echo "  not build: it rolls what 'make build-agents' last made."; \
	   fi; \
	   if [ $$bad -eq $$moved ]; then \
	     echo ""; \
	     echo "  ⚠ Not a deploy failure, but these workloads run the code of that build, NOT this"; \
	     echo "    checkout. To run this checkout:"; \
	     echo "      make build-agents && make load-images && make deploy-all"; \
	   else \
	     echo "  $$((bad - moved)) of them run NEITHER this checkout NOR the last build on this host, so"; \
	     echo "  the image never reached those pods: the import or the rollout did not take, or the"; \
	     echo "  build ran somewhere else."; \
	     echo "      make build-agents && make load-images && make deploy-all"; \
	     exit 1; \
	   fi; \
	 else \
	   echo "  all $$seen workload(s) run this checkout."; \
	 fi; \
	 [ "$$cfail" -eq 0 ] || exit "$$cfail"; \
	 [ "$$wfail" -eq 0 ] || exit "$$wfail"
	@echo ""
	@$(MAKE) --no-print-directory check-images

load-images: require-sudo ## Import images into k3s containerd (single-node). Needs root (containerd socket).
	@if [ "$${SKIP_HOST_PREFLIGHT:-}" != "1" ]; then bash scripts/preflight-host.sh --k3s-only; fi
	@for img in $(IMAGES); do \
	   echo "  [load] $$img"; \
	   docker save "$$img" | sudo k3s ctr images import -; \
	 done

refresh-images: require-sudo build-agents load-images ## Rebuild our images → import into k3s → restart every workload that runs one, iris-mcp first; stops when iris-mcp does not serve or the bridge does not end on the build iris-mcp runs. Prompts for sudo (containerd import).
	@ws=$$($(KUBE) -n $(NS) get deploy,sts,ds \
	         -o jsonpath='{range .items[*]}{.kind}/{.metadata.name} {.spec.template.spec.containers[*].image} {.spec.template.spec.initContainers[*].image}{"\n"}{end}' 2>/dev/null \
	       | grep -F 'aletheia-soc/' | cut -d' ' -f1 | tr 'A-Z' 'a-z' | sort || true); \
	  [ -n "$$ws" ] || { echo "  ⛔ no live workload runs an aletheia-soc/* image — wrong namespace ($(NS))?"; exit 1; }; \
	  roll=$$(printf '%s\n' "$$ws" | grep -v '^statefulset/' | grep -vx 'deployment/iris-mcp' || true); \
	  hold=$$(printf '%s\n' "$$ws" | grep    '^statefulset/' || true); \
	  echo "[refresh-images] restarting $$(printf '%s\n' "$$roll" | grep -c . || true) workload(s) that run an aletheia-soc/* image…"; \
	  pair_after="The images were built and imported. Because of this stop the workloads that run them were NOT all restarted: run make refresh-images again afterwards"; \
	  $(iris_mcp_first); \
	  for w in $$roll; do $(KUBE) -n $(NS) rollout restart "$$w" 2>/dev/null | sed 's/^/  /' \
	    || { [ "$$w" != deployment/cep-iris-bridge ] || pair_stop 1 "deploy/cep-iris-bridge could NOT be restarted after iris-mcp was" "iris-mcp was restarted onto the image this cluster holds and the bridge was not. When that is another build: $$p_c3"; \
	         echo "  (skip $$w)"; }; done; \
	  if grep -qx deployment/cep-iris-bridge <<<"$$roll"; then pair_proved 1 1; fi; \
	  echo "[refresh-images] waiting — rollout restart is async, so checking now would report the OLD pods"; \
	  for w in $$roll; do \
	    g=$$($(KUBE) -n $(NS) get "$$w" -o jsonpath='{.spec.template.spec.terminationGracePeriodSeconds}' 2>/dev/null || true); \
	    g=$${g:-30}; \
	    $(KUBE) -n $(NS) rollout status "$$w" --timeout=$$((g + 120))s >/dev/null 2>&1 \
	      || echo "  ⚠ $$w did not finish rolling within $$((g + 120))s (grace $$g) — may still be terminating; re-run make check-images"; \
	  done; \
	  for w in $$hold; do \
	    echo "  ⚠ $$w runs one of our images and was NOT restarted (data store). If its image changed:"; \
	    echo "      $(KUBE) -n $(NS) rollout restart $$w"; \
	  done
	@echo "[refresh-images] CronJobs/Jobs pick the new image up on their next run."
	@echo "[refresh-images] a changed image REFERENCE also needs its manifest applied — the check below says which."
	@AI_LAYOUT='$(AI_LAYOUT)' bash scripts/check-image-drift.sh || echo "  ↑ drift remains — see above (refresh-images itself completed)"

shellflags-status: ## Is `.SHELLFLAGS` actually in force on THIS make? (3.82+ only — 3.81 ignores it). Exit 1 = not in force.
	@if [ -n "$(SHELLFLAGS_LIVE)" ]; then \
	   echo "  ✅ .SHELLFLAGS is in force on GNU make $(MAKE_VERSION) — recipes run with -e -u -o pipefail."; \
	 else \
	   echo "  ✗ GNU make $(MAKE_VERSION) IGNORES .SHELLFLAGS (3.82+ only): recipes here would run under"; \
	   echo "    \`sh -c\`, so a failure mid-line is stepped over and the target still reports success."; \
	   echo "    Refused here: the bring-up, deploy, teardown and measurement entry points, whose"; \
	   echo "    recipes are joined blocks. Everything else runs — a single-command recipe fails its"; \
	   echo "    target with or without the flags. Install GNU make 3.82+ (macOS: \`brew install"; \
	   echo "    make\`, then \`gmake\`)."; \
	   exit 1; \
	 fi

check-images: ## [CLUSTER] Is the cluster running what the repo says? Flags STALE builds and UNAPPLIED manifest image changes.
	@rc=0; AI_LAYOUT='$(AI_LAYOUT)' bash scripts/check-image-drift.sh || rc=$$?; \
	 case $$rc in 0) ;; 1) [ -z "$(STRICT)" ] || exit $$rc ;; *) exit $$rc ;; esac

status: ## One-shot debug dashboard: pods (+ what is not Running) · image drift · ollama lanes · agent completion. THE go-to; deeper: agent-stats / debug-dataflow / normalisation-health / debug-all / s3-source-status.
	@echo "═════════ 1. PODS ═════════  (Pending / CrashLoop / high RESTARTS → start here)"
	@$(KUBE) -n $(NS) get pods 2>/dev/null || echo "  (cluster unreachable)"
	@echo ""; echo "  not Running/Completed:"
	@$(KUBE) -n $(NS) get pods --no-headers 2>/dev/null | awk '$$3!="Running" && $$3!="Completed"{print "    "$$1"  "$$3"  (restarts "$$4")"}' || true
	@echo ""; echo "═════════ 2. IMAGE DRIFT ═════════  (STALE build = agents 0/N done → make refresh-images)"
	@$(MAKE) --no-print-directory check-images \
	  || echo "  ⚠ section 2 ended non-zero — its own finding is in the lines above; this dashboard prints all four sections either way"
	@echo ""; echo "═════════ 3. OLLAMA LANES ═════════  (pulled / loaded / readiness — GPU lanes)"
	@$(MAKE) --no-print-directory ollama-status \
	  || echo "  ⚠ section 3 ended non-zero — its own finding is in the lines above; this dashboard prints all four sections either way"
	@echo ""; echo "═════════ 4. AGENTS ═════════  (AI completion of recent cases; CASES=N to widen)"
	@$(MAKE) --no-print-directory agent-status \
	  || echo "  ⚠ section 4 ended non-zero — its own finding is in the lines above; this dashboard prints all four sections either way"
	@echo ""; echo "deeper:  make agent-stats  ·  make debug-dataflow  ·  make normalisation-health  ·  make s3-source-status  ·  make debug-all (full dump → pipe to a file)"

teardown: ## Delete ALL workloads in the namespace (keeps PVCs + namespace + secrets). Reverse deploy order.
	$(call list_destroy,WORKLOADS — PVCs/namespace/secrets are KEPT,$(KUBE) -n $(NS) get $(TEARDOWN_GET) -R --ignore-not-found -o name)
	$(call confirm_destroy,$(NS),the workloads listed above)
	-helm uninstall redpanda -n $(NS)
	@fails=""; \
	 for p in $(TEARDOWN_PATHS); do \
	   $(KUBE) delete -f $$p --ignore-not-found --recursive || fails="$$fails $$p"; \
	 done; \
	 [ -z "$$fails" ] || echo "  ⚠ delete reported an error for:$$fails — the read-back below is what judges it"
	@nsrc=0; nserr=$$($(KUBE) get ns $(NS) 2>&1 >/dev/null) || nsrc=$$?; \
	 if [ "$$nsrc" -ne 0 ]; then \
	   case "$$nserr" in \
	     *NotFound*|*"not found"*) \
	       echo "  ✅ teardown — namespace '$(NS)' is absent, so there was nothing to delete."; exit 0;; \
	     *) echo "  ✗ UNMEASURED — the deletes above are tolerant by design and this could not read back"; \
	        echo "    what is left, so 'workloads gone' is unproven:"; \
	        printf '%s\n' "$$nserr" | awk 'NF{print "      "$$0}'; exit 2;; \
	   esac; \
	 fi; \
	 for i in $$(seq 1 6); do \
	   raw=$$($(KUBE) -n $(NS) get $(foreach p,$(TEARDOWN_PATHS),-f $(p)) -R --ignore-not-found \
	          -o name 2>&1 || echo READ_FAILED); \
	   helm=$$($(KUBE) -n $(NS) get deploy,sts,ds -l app.kubernetes.io/instance=redpanda \
	           -o name 2>&1 || echo READ_FAILED); \
	   left=$$(printf '%s\n%s\n' "$$raw" "$$helm" \
	           | awk -F/ 'NF==2 && $$1 ~ /^(deployment|statefulset|daemonset|job|cronjob)/{print $$0}' \
	           | sort -u); \
	   case "$$raw$$helm" in *READ_FAILED*) left="READ_FAILED";; esac; \
	   [ -n "$$left" ] || break; \
	   [ "$$i" -lt 6 ] || break; \
	   sleep 5; \
	 done; \
	 if [ "$$left" = "READ_FAILED" ]; then \
	   echo "  ✗ UNMEASURED — the namespace is there but what the deletes targeted could not be listed,"; \
	   echo "    so 'workloads gone' is unproven:"; \
	   printf '%s\n%s\n' "$$raw" "$$helm" | awk 'NF{print "      "$$0}'; \
	   exit 2; \
	 elif [ -z "$$left" ]; then \
	   echo "  ✅ teardown — every workload the deletes targeted is gone, read back from the same"; \
	   echo "     manifests they were given, plus the redpanda helm release. PVCs + namespace +"; \
	   echo "     secrets kept; k8s/00-base (falco, sysctl-tuner) is not torn down by this target."; \
	 else \
	   n=$$(printf '%s\n' "$$left" | awk 'NF{c++} END{print c+0}'); \
	   echo "  ✗ $$n workload(s) SURVIVED the teardown — they are in the manifests the deletes were"; \
	   echo "    given, and they are still here. Read back now:"; \
	   printf '%s\n' "$$left" | awk 'NF{print "      "$$0}'; \
	   exit 1; \
	 fi

teardown-all: ## Dev-only: FULL wipe — namespace + ALL PVCs (DATA!) + GPU plugin. Lists EVERY component it deletes (scripts/teardown-list.py) + prompts first (FORCE=1 to skip). Keeps images + host, except Ceph's OSD.
	@python3 scripts/teardown-list.py --ns $(NS) --rook-ns $(ROOK_NS) --ollama-store $(OLLAMA_STORE) || echo "   ⚠ teardown-list stopped — this screen is INCOMPLETE"
	@echo ""
	$(call list_destroy,NOW: PVCs (name status volume capacity) — local-path data GONE FROM DISK,$(KUBE) -n $(NS) get pvc --no-headers)
	$(call list_destroy,NOW: PODS — force-killed with grace 0 (no flush),$(KUBE) -n $(NS) get pods --no-headers)
	$(call list_destroy,NOW: pods in $(ROOK_NS),$(KUBE) -n $(ROOK_NS) get pods --no-headers)
	$(call list_destroy,NOW: Ceph on this host (sudo),$(SUDO_SCRIPT) $(INFRA_DIR)/scripts/teardown-host-net.sh --ceph-only --list)
	$(call confirm_destroy,$(NS),every component listed above)
	-helm uninstall redpanda -n $(NS)
	@echo "Deleting namespace '$(NS)' (cascade: PVCs → PVs)…"
	-$(KUBE) delete namespace $(NS) --ignore-not-found --wait=false
	@ready=$$($(KUBE) get nodes -o jsonpath='{range .items[*]}{range @.status.conditions[?(@.type=="Ready")]}{.status}{"\n"}{end}{end}' 2>/dev/null | grep -c '^True' || true); \
	 total=$$($(KUBE) get nodes --no-headers 2>/dev/null | grep -c . || true); \
	 if [ "$${total:-0}" -gt 0 ] && [ "$${ready:-0}" -eq "$${total:-0}" ]; then \
	   n=$$($(KUBE) -n $(NS) get pods --no-headers 2>/dev/null | grep -c . || true); \
	   [ "$${n:-0}" -eq 0 ] || { echo "  force-deleting $$n pod(s) — grace 0, their PVCs are going anyway"; \
	     $(KUBE) -n $(NS) delete pod --all --grace-period=0 --force >/dev/null 2>&1 || true; }; \
	 else \
	   echo "  ⚠ $${ready:-0}/$${total:-?} node(s) Ready — NOT force-deleting: with a dead kubelet"; \
	   echo "    that removes the pod object while its container keeps running. The ordinary delete"; \
	   echo "    still runs; fix the node and re-run."; \
	 fi
	@for i in $$(seq 1 24); do $(KUBE) get ns $(NS) &>/dev/null || { echo "  namespace gone."; break; }; sleep 5; done
	@if $(KUBE) get ns $(NS) &>/dev/null; then \
	  echo "⚠️  namespace still Terminating — reading WHY before touching anything…"; \
	  KUBECTL="$(KUBE)" python3 scripts/ns-terminating-rescue.py $(NS) || true; \
	  sleep 3; \
	fi
	@$(MAKE) --no-print-directory ceph-reset FORCE=1
	-$(KUBE) delete -f $(K8S_DIR)/00-base/nvidia-device-plugin.yaml --ignore-not-found   # lives in kube-system
	@echo ""
	@if $(KUBE) get ns $(NS) &>/dev/null; then \
	  echo "⚠️  namespace '$(NS)' STILL present — inspect: kubectl get all,pvc -n $(NS)"; \
	else \
	  echo "✅ teardown-all — clean slate (containerd images kept → no re-pull needed). Next: make up"; \
	fi
	@echo "   host log collectors untouched (/var/ossec, /opt/log, /mnt/data): after make up, issue their sources' tokens again"

ceph-reset: ## DESTRUCTIVE — remove Ceph and its data (Rook operator, cluster, object store, namespace rook-ceph, the OSD file, LV aletheia-ceph, /var/lib/rook) — the lake, the vault, the backups and Flink's checkpoints — keeping everything else. To resize the OSD: set CEPH_OSD_SIZE, then make ceph-reset && sudo make setup-host && make deploy-ceph. Lists what goes and asks to type $(ROOK_NS) first (FORCE=1 skips).
	@python3 scripts/teardown-list.py --section ceph --rook-ns $(ROOK_NS) || echo "   ⚠ teardown-list stopped — this screen is INCOMPLETE"
	$(call list_destroy,NOW: Ceph on this host (sudo),$(SUDO_SCRIPT) $(INFRA_DIR)/scripts/teardown-host-net.sh --ceph-only --list)
	$(call confirm_destroy,$(ROOK_NS),Ceph in $(ROOK_NS) and its host parts listed above)
	@echo "Deleting Ceph ($(ROOK_NS)): the operators, then the namespace…"; \
	 helm uninstall rook-ceph -n $(ROOK_NS) --wait >/dev/null 2>&1 || echo "  (no rook-ceph Helm release)"; \
	 $(KUBE) delete namespace $(ROOK_NS) --ignore-not-found --wait=false >/dev/null || echo "  ⚠ the delete of namespace $(ROOK_NS) failed — read back below"; \
	 if $(KUBE) wait --for=delete namespace/$(ROOK_NS) --timeout=60s >/dev/null 2>&1; then \
	   echo "  namespace $(ROOK_NS) gone."; \
	 else \
	   KUBECTL="$(KUBE)" NS_RESCUE_WAIT=120 python3 scripts/ns-terminating-rescue.py $(ROOK_NS) --clear-finalizers \
	     || { echo "  ✗ Ceph's host parts KEPT: namespace $(ROOK_NS) is still there, and deploy-ceph cannot install into it"; exit 1; }; \
	 fi
	FORCE=1 $(SUDO_SCRIPT) $(INFRA_DIR)/scripts/teardown-host-net.sh --ceph-only

##@ Logs & debug

logs-flink:       ## Tail Flink jobmanager + taskmanager.
	$(KUBE) -n $(NS) logs -l app=flink --tail=100 --prefix
logs-tora:        ## Tail TORA (triage agent) — includes its LLM lane banner.
	$(KUBE) -n $(NS) logs -l app=tora-agent --tail=100 --prefix
logs-vera:        ## Tail VERA (deep-dive agent) — `[vera] act` lines are the proof it queried.
	$(KUBE) -n $(NS) logs -l app=vera-agent --tail=100 --prefix
logs-kira:        ## Tail Kira (orchestrator) — grep KIRA_STALL here, not `error`.
	$(KUBE) -n $(NS) logs -l app=kira-agent --tail=100 --prefix
logs-vector-gw:   ## Tail both ingest tiers, every replica: the Vector Intake (customer listeners) and the Vector Gateway (OCSF mapping).
	$(KUBE) -n $(NS) logs -l 'app in (vector-intake, vector-gateway)' --tail=100 --prefix
logs-vector-sink: ## Tail the Vector sink (Redpanda → ClickHouse soc.events_recent).
	$(KUBE) -n $(NS) logs -l app=vector-sink --tail=100
logs-falco:       ## Falco runtime alerts from every node.
	$(KUBE) -n $(NS) logs -l app=falco --tail=50 --prefix
logs-collector:   ## Vector agent (k3s audit log + pod stdout collector) from every node.
	$(KUBE) -n $(NS) logs -l app=vector-agent --tail=50 --prefix

logs-dlq: ## Tail the OCSF DLQ topic from inside a Redpanda pod.
	$(KUBE) -n $(NS) exec -it redpanda-0 -- rpk topic consume soc-dlq -n 10 --offset end || true

logs-unparsed: ## Tail the vendor-unmatched topic.
	$(KUBE) -n $(NS) exec -it redpanda-0 -- rpk topic consume soc-unparsed -n 10 --offset end || true

debug-job: ## Grab a Job's pod logs before it's GC'd. make debug-job JOB=<name> [F=<manifest>]  (F= re-runs a failed job)
	@test -n "$(JOB)" || { echo "usage: make debug-job JOB=<job-name> [F=<manifest.yaml>]   # F= delete+re-apply to re-run a failed job"; exit 2; }
	@if [ -n "$(F)" ]; then \
	  echo "── re-running job/$(JOB) from $(F)"; \
	  $(KUBE) -n $(NS) delete job "$(JOB)" --ignore-not-found >/dev/null 2>&1 || true; \
	  $(KUBE) apply -f "$(F)"; \
	fi
	@echo "── waiting for a pod of job/$(JOB) (Jobs delete their pod on BackoffLimitExceeded — this catches it in time)…"
	@for i in $$(seq 1 30); do \
	  p=$$($(KUBE) -n $(NS) get pod -l job-name="$(JOB)" -o jsonpath='{.items[-1:].metadata.name}' 2>/dev/null); \
	  if [ -n "$$p" ]; then \
	    sleep 4; \
	    echo "── logs ($$p):"; $(KUBE) -n $(NS) logs "$$p" --all-containers=true --tail=80 2>&1 || true; \
	    echo "── previous instance (if it crash-looped):"; $(KUBE) -n $(NS) logs "$$p" --all-containers=true --previous --tail=80 2>/dev/null || echo "   (none)"; \
	    echo "── events:"; $(KUBE) -n $(NS) describe pod "$$p" 2>&1 | sed -n '/Events:/,$$p' | head -20; \
	    exit 0; \
	  fi; \
	  sleep 2; \
	done; \
	echo "⚠  no pod for job/$(JOB) within ~64s (job absent? pass F=<manifest> to re-run it)"

debug-dataflow: ## Read-only: where a log stopped, hop by hop — intake (received, accepted, refused) → normalizer (OCSF out, unparsed, DLQ) → bus (every consumer group Stable, its lag) → the recent-events table soc.events_recent (events in the window, newest arrival per tenant) vs the lake → the four Flink jobs, hunt-engine → the bridge (paused now?). Vector counters are summed over every replica; anything unread is UNMEASURED. A source sends and nothing lands for its tenant: make intake-status first. [TENANT=] [HOST=] [PATTERN=] [MINUTES=60] [ALLOW_EMPTY=group,…] [JSON=1] Exit 0 with the verdict; STRICT=1 returns 1 BROKEN or DEGRADED, 2 UNMEASURED.
	@NS=$(NS) KUBE="$(KUBE)" python3 -B scripts/debug-dataflow.py \
	  $(if $(TENANT),--tenant '$(TENANT)') $(if $(HOST),--host '$(HOST)') \
	  $(if $(PATTERN),--pattern '$(PATTERN)') $(if $(MINUTES),--minutes '$(MINUTES)') \
	  $(if $(ALLOW_EMPTY),--allow-empty '$(ALLOW_EMPTY)') $(if $(JSON),--json) $(if $(STRICT),--strict)

rebuild: ## Bring ONE workload back from this checkout: APP=<name> builds its image when we build it, applies its layer's manifests, restarts it and waits; when it does not come up, prints its events and last lines. A new agents image restarts iris-mcp and the bridge too; it says what else it restarted. [WAIT=300]
	@KUBE="$(KUBE)" NS=$(NS) MAKE='$(MAKE)' WAIT='$(WAIT)' bash scripts/rebuild-app.sh '$(APP)'

incident-test: ## Can this deployment work an incident: send two attacks and one harmless piece of administrator's work as test tenant lab, then report for each the alert, the case, what the AI agents concluded and how long it took. Run make smoke-test SETUP=1 first. [ONLY=id,id] [WAIT=3600] LIST=1 prints the scenarios
	@NS=$(NS) KUBE="$(KUBE)" SITE_ENV='$(SITE_ENV)' python3 -B scripts/incident-test.py $(if $(LIST),--list) $(if $(ONLY),--only '$(ONLY)') $(if $(WAIT),--wait '$(WAIT)')

benchmark-cases: ## What this host's GPUs give, read only: cases the agents concluded an hour, minutes a case, tokens a second and a case, over the last HOURS (24, at most 168). SEND=<rounds> first sends that many rounds of the incident test's scenarios as test tenant lab and waits for them [WAIT=7200]
	@NS=$(NS) KUBE="$(KUBE)" SITE_ENV='$(SITE_ENV)' python3 -B scripts/benchmark.py cases $(if $(HOURS),--hours '$(HOURS)') $(if $(SEND),--send '$(SEND)') $(if $(WAIT),--wait '$(WAIT)')

benchmark-eps: ## Events a second this host keeps up with: sends harmless events through the intake as test tenant lab, HOLD seconds (300, at least 200) at each of RATES ("500 1000 2000 4000"), and stops at the first rate something falls behind or is lost. WRITES: up to 2.25 million rows that stay 7 days in ClickHouse and 365 days in the vault; alerts of real traffic wait behind the load. Run make smoke-test SETUP=1 first
	@NS=$(NS) KUBE="$(KUBE)" SITE_ENV='$(SITE_ENV)' python3 -B scripts/benchmark.py eps $(if $(RATES),--rates '$(RATES)') $(if $(HOLD),--hold '$(HOLD)')

check-incident-test: ## Offline: the incident scenarios through the real gateway VRL and the Sigma rules: each attack raises the alert it names, the harmless work raises none.
	@python3 -B scripts/incident-test.py --check

smoke-test: ## On the platform's own host, in one command: make smoke-test SETUP=1 adds what is absent of test tenant lab, its source smoke-host and a token (kept in ~/.config/aletheia, mode 600, never printed; nothing already there is changed), then runs the test as that tenant. Otherwise: send a few benign Atomic-style log events (nothing runs on a host) through the intake with the tenant's token and read each hop back: a push with no token refused, the push accepted, the recent-events store (as the agents' reader), the lake, and the alerts the catalog proves (scripts/smoke-atomic-tests.yaml). Refuses unless the tenant is marked as a test tenant (registry tier test/smoke/sandbox/dev/lab or SMOKE_TEST_TENANTS) or CONFIRM=1 is given, because events land in the tenant's real indices (hostname atomic-smoke-<run>) and may reach the AI tier and open a case. Run it from an address in the source's NETWORKS, where kubectl reaches the cluster; a tenant with no lake reader account of its own needs SKIP_LAKE=1. TENANT=<t> TOKEN_FILE=<file outside the repo> [CONFIRM=1] [CA_FILE=, default make -s intake-ca-cert] [INTAKE_URL=, default the site file's first INTAKE_TLS_NAMES] [VIA=gateway: skips the intake's authentication] [TECH=T1490,…] [WAIT=120] [SKIP_LAKE=1] [CASES=1] [LIST=1] [DRY_RUN=1] [JSON=1] Exit 0 with the verdict; STRICT=1 returns 1 FAIL, 2 UNMEASURED; 2 a refused configuration.
	@NS=$(NS) KUBE="$(KUBE)" SITE_ENV='$(SITE_ENV)' python3 -B scripts/smoke-test.py \
	  $(if $(TENANT),--tenant '$(TENANT)') $(if $(TECH),--tech '$(TECH)') $(if $(VIA),--via '$(VIA)') \
	  $(if $(CONFIRM),--confirm) $(if $(LIST),--list) $(if $(DRY_RUN),--dry-run) $(if $(WAIT),--wait '$(WAIT)') \
	  $(if $(SKIP_LAKE),--skip-lake) $(if $(CASES),--cases) $(if $(SETUP),--setup) \
	  $(if $(TOKEN_FILE),--token-file '$(TOKEN_FILE)') $(if $(INTAKE_URL),--intake-url '$(INTAKE_URL)') \
	  $(if $(CA_FILE),--ca-file '$(CA_FILE)') $(if $(JSON),--json) $(if $(STRICT),--strict)

##@ Gates & quality (preflight / CI)

gates: check-vrl-syntax check-detections check-fp-fixtures check-hunt-fixtures check-sigma-rules check-debug-dataflow check-smoke-atomic check-incident-test ## Every static gate over the files of this tree, no Java and no cluster (a gate that needs `vector` runs it, or its image in docker) — what CI runs on each PR.
	@echo "  ✅ all static gates hold"

prepull-images: ## Pre-pull all third-party images into k3s containerd AND the build bases into the docker store (about 8 GB on a fresh host; `make up` runs it when a build base is absent, run it first on a slow or air-gapped network). An image already complete in its store is skipped; PREPULL_REFRESH=1 pulls all again.
	@bases=$$(SITE_ENV='$(abspath $(SITE_ENV))' AI_LAYOUT='$(AI_LAYOUT)' bash scripts/prepull-images.sh --bases) && \
	 sudo SITE_ENV='$(abspath $(SITE_ENV))' AI_LAYOUT='$(AI_LAYOUT)' PREPULL_REFRESH='$(PREPULL_REFRESH)' DOCKER_BASES="$$bases" bash scripts/prepull-images.sh

HOST_SCAN = SITE_ENV='$(SITE_ENV)' OLLAMA_STORE='$(OLLAMA_STORE)' AI_LAYOUT='$(if $(filter command line environment,$(origin AI_LAYOUT)),$(AI_LAYOUT),)' python3 -B scripts/host-scan.py
scan: ## Read-only, before anything is installed: this host's CPU, RAM, disk and NVIDIA cards against what each AI layout needs (docs/REQUIREMENTS.md in the release); names the layout the deploy will use and the layouts that fit. STRICT=1 exits 1 when the selected layout is short; `make up` runs it first and stops only on the cards.
	@$(HOST_SCAN)

preflight-host: ## Check the three HOST prerequisites `make up` needs and does not create: build bases in the docker store, the Falco kmod matching its userspace, and the AI layout's LLM lane models and GPU pins. Read-only; names the command to run for each. `make up` runs it first (SKIP_HOST_PREFLIGHT=1 to bypass).
	@AI_LAYOUT='$(AI_LAYOUT)' bash scripts/preflight-host.sh

check-detections: ## Lint detections/registry.yaml + hunts MITRE metadata; `ARGS=--list` for the matrix.
	@python3 scripts/check-detection-metadata.py $(ARGS)

.PHONY: content-map content-bundle
content-map: ## Regenerate python/agents/playbooks/map/detections.yaml, the detection-to-playbook map, from detections/registry.yaml and hunts/*.yaml (run after adding a detection or changing its `playbook:`).
	@python3 scripts/content-bundle.py map

content-bundle: ## Build the investigation content bundle from the tree into .aletheia-content/<hash>.bundle and print its hash. Offline. Refuses (exit 2, nothing written) a map that is not current, content the loader would refuse (shape, checks) or a bundle past its size ceilings; reads the file back as the loader does.
	@python3 scripts/content-bundle.py build

CONTENT_LOADERS = kira-agent tora-agent vera-agent iris-mcp cep-iris-bridge feedback-collector hunt-engine
CONTENT_WAIT_S := 300
CONTENT_POLL_S := 5
CONTENT_FROM := .aletheia-content
content_args = --kube "$(KUBE)" --ns $(NS) $(if $(CONTENT_SECRETS),--secrets "$(CONTENT_SECRETS)" --secrets-given,--secrets $(K8S_DIR)/00-base/secrets.yaml) --from $(CONTENT_FROM) --workloads "$(CONTENT_LOADERS)" --wait $(CONTENT_WAIT_S) --poll $(CONTENT_POLL_S) $(if $(filter 1,$(STRICT)),--strict)
.PHONY: content-activate content-rollback content-cold content-status content-drift
content-activate: ## Put bundle H in force on every content-loading workload: refuses (exit 2, nothing written) a key the cluster does not hold, a workload that cannot be asked or does not verify signatures, and a file that is not bundle H, and a bundle any workload's own code refuses; then signs it and a pointer with the key in secrets.yaml (CONTENT_SECRETS=<path> names another file that holds it, on a deploy with no secrets.yaml), writes secret/aletheia-content whole (the outgoing bundle kept as previous), reads it back, and waits up to CONTENT_WAIT_S for each workload to say it runs H. One line per workload, one line per workload whose Deployment runs more than one pod (one is asked), and a verdict. The script exits 0 when a workload is not on H or runs more pods, 1 with STRICT=1; 2 refused, 3 fault, 4 read back otherwise; through make every non-zero code reaches the caller as make's own 2, the script's code in make's `Error N` line. H=<hash> (make content-bundle prints it)
	@python3 scripts/content-bundle.py activate $(content_args) --hash "$(H)"

content-rollback: ## Activate the pointer's previous bundle again (content-activate of it, signed now, after every workload's own code validated it); when one refuses it, a named refusal (exit 2) and pointer and bundles stay.
	@python3 scripts/content-bundle.py rollback $(content_args)

content-cold: ## Empty secret/aletheia-content (no pointer, no signature needed): every content-loading workload runs its image's own baseline; waits like content-activate.
	@python3 scripts/content-bundle.py cold $(content_args)

content-status: ## Read-only: the public key the workloads mount (and whether it is secrets.yaml's), the pointer of secret/aletheia-content and whether it is signed, and per workload the hash it runs, where it came from (cold, pointed, kept, previous, baseline), its serial, its build and its image's baseline.
	@python3 scripts/content-bundle.py status $(content_args)

content-drift: ## Read-only, run by make deploy-all: from what each workload says it runs, one warning line naming those that do not run what secret/aletheia-content puts in force (the pointer's active bundle, or with no pointer their image's baseline) and what each runs; when all do, one line, with the two commands, when the pointer keeps another bundle in force than the images' baseline; and one line while ConfigMap aletheia-content of the build before is in the cluster. A deploy never rewrites or deletes the pointer.
	@python3 scripts/content-bundle.py drift $(content_args)

check-fp-fixtures: ## Negative fixtures — assert no single-event hunt matches a benign-activity corpus (matches-everything guard).
	@python3 scripts/check-fp-fixtures.py

check-hunt-fixtures: ## Per-hunt fixtures — the attack shape must fire and each hunt's own near-miss must not. FIXTURES_MIN_HUNTS=<n> is the coverage floor.
	@python3 scripts/check-hunt-fixtures.py

check-vrl-syntax: ## Fail on the four VRL errors the gateway documents (E203/E651/E102/E105) — runs WITHOUT docker, unlike vector-validate.
	@python3 scripts/check-vrl-syntax.py

check-debug-dataflow: ## Offline self-test of debug-dataflow: its diagnosis rules, its counters read by component id, and every component id it reads present in the shipped Vector configs.
	@python3 -B scripts/debug-dataflow.py --check

check-smoke-atomic: ## Offline: the smoke catalog through the real gateway VRL (class, hostname, canary in raw) and each expected Sigma detection by the Flink matcher's rule evaluation (`vector` or docker; without either UNMEASURED, exit 2).
	@python3 -B scripts/smoke-test.py --check

check-worm-enforced: ## [CLUSTER] Prove an S3 store REFUSES a delete inside a COMPLIANCE retention window — the only honest answer to "is the archive immutable?". Runs OUTSIDE the cluster so a CANDIDATE store can be tested before adopting it. S3_ENDPOINT=… AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… For Ceph RGW (deploy-ceph): port-forward svc/rook-ceph-rgw-soc in rook-ceph to 8080, S3_ENDPOINT=http://localhost:8080, the keys of secret object-store-admin-credentials (owner of the probe's bucket, so only the lock can refuse).
	@command -v aws >/dev/null || { echo "  ❌ needs the aws CLI"; exit 2; }
	@[ -n "$${AWS_ACCESS_KEY_ID:-}" ] || { echo "  ❌ set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY."; \
	  echo "     Deliberately NOT read from the cluster Secret: the point is to run this against a"; \
	  echo "     candidate store on a laptop BEFORE adopting it. For the live vault, port-forward:"; \
	  echo "     $(KUBE) -n $(ROOK_NS) port-forward svc/rook-ceph-rgw-soc 8080:80"; \
	  echo "     then S3_ENDPOINT=http://localhost:8080 make check-worm-enforced, with the keys of secret"; \
	  echo "     object-store-admin-credentials (the owner of the probe's bucket)"; exit 2; }
	@rc=0; bash scripts/check-worm-enforcement.sh || rc=$$?; \
	case $$rc in 0) ;; 1|4) [ -z "$(STRICT)" ] || exit $$rc ;; *) exit $$rc ;; esac

##@ Data, baselines & diagnostics

net-baseline: ## Learn where each account/asset normally logs in from (ClickHouse). ARGS=--configmap emits YAML to review + apply.
	@$(KUBE) -n $(NS) exec deploy/hunt-engine -- python -m hunt_engine.net_baseline $(ARGS)

crown-jewels: ## List crown-jewel candidates the platform learned from logs (soc.assets, last 14 days). ARGS=<tenant> to scope.
	@$(KUBE) -n $(NS) exec deploy/hunt-engine -- python -m hunt_engine.crown_scan $(ARGS)

tenant_facts = KUBE="$(KUBE)" NS="$(NS)" python3 scripts/tenant-facts.py
tenant_facts_args = [ -n "$(STORE)" ] && [ -n "$(DIR)" ] || { \
	  echo "  ✗ refused: name the store and the directory, STORE=known-env|infrastructure|crown-jewels DIR=<directory>"; exit 2; }

tenant-facts-status: ## Read only: what the cluster holds as each tenant's declared facts (ConfigMaps aletheia-known-env, aletheia-infrastructure, aletheia-crown-jewels): their files, every problem the readers' validators find, every key no reader reads, and every file that differs from the copy tenant-facts-set validated (`<name>.good`). verify-deploy fails on any of them.
	@$(tenant_facts) status

tenant-facts-get: ## Write the cluster's files of one store into an empty directory, to edit, with the digest of what was fetched (a dot-file tenant-facts-set checks): STORE=known-env|infrastructure|crown-jewels DIR=<directory>. The validated copies (`<name>.good`) are not exported. Changes nothing on the cluster.
	@$(tenant_facts_args)
	@$(tenant_facts) get "$(STORE)" "$(DIR)"

tenant-facts-set: ## The one writer of a tenant's declared facts: validate every file of DIR (fetched by tenant-facts-get) with the readers' own validators, then replace the ConfigMap whole, each file with its validated copy `<name>.good`. STORE=known-env|infrastructure|crown-jewels DIR=<directory>. One problem refuses the write and the cluster keeps what it had; so does a cluster that changed since the fetch. A file the cluster holds and DIR lacks is removed only when REMOVE=<key,key> names exactly those. DRY_RUN=1 validates and compares, writes nothing. A refusal prints `✗ refused`, a fault `✗ fault`; make's exit status is 2 for both. No pod restarts.
	@$(tenant_facts_args)
	@$(tenant_facts) set "$(STORE)" "$(DIR)" $(if $(strip $(REMOVE)),--remove "$(strip $(REMOVE))") $(if $(filter 1,$(DRY_RUN)),--dry-run)

debug-all: ## Full read-only cluster diagnostic dump. Pipe to a file for incidents.
	@NS=$(NS) KUBE="$(KUBE)" OLLAMA_LANES="$(OLLAMA_LANES)" ROOK_NS=$(ROOK_NS) bash scripts/k8s-diagnostic.sh

k3s-enable-audit: ## Turn on kube-apiserver auditing on an ALREADY-installed k3s node (edits the systemd unit + restarts k3s). Run with sudo.
	@bash scripts/k3s-enable-audit.sh

falco-driver: ## Re-run the Falco kmod build alone (setup-host already does it as step 8b). Run with sudo; DKMS rebuilds it on kernel upgrades.
	@bash scripts/falco-install-kmod-dkms.sh

.PHONY: normalisation-health
normalisation-health: ## Read-only: per tenant and control, the fill of each column the NORMALISATION contract requires, soc-unparsed and soc-dlq records, lake rows minus index documents and the sink's discards; each detection against whether what it reads is collected; a control with no event is named, an unreadable source is UNMEASURED. TENANT=<t> DAYS=7 RUN=<marker token in raw> OUT=<file, default .aletheia-out/normalisation/latest.json> JSON=1 STRICT=1 (GAPS rc 1, UNMEASURED rc 4). `make debug-all` prints it as §16c.
	@python3 -B scripts/normalisation-health.py $(if $(TENANT),--tenant '$(TENANT)') $(if $(DAYS),--days '$(DAYS)') $(if $(RUN),--run '$(RUN)') $(if $(OUT),--out '$(OUT)') $(if $(JSON),--json) $(if $(STRICT),--strict)

VECTOR_CHECK := /tmp/aletheia-vector-check-$(shell id -u).yaml
VECTOR_DATA  := /tmp/aletheia-vector-data-$(shell id -u)

vector-validate: ## Lint the intake, gateway and sink configs with `vector validate` — reads the FILES, so it gates a deploy instead of grading one.
	@python3 -c "import yaml,sys; \
	  [open(out,'w').write('data_dir: $(VECTOR_DATA)\n' + yaml.safe_load(open('$(K8S_DIR)/03-pipeline/vector-'+tier+'-configmap.yaml'))['data']['vector.yaml']) \
	   for tier, out in (('gateway','$(VECTOR_CHECK)'), ('intake','$(VECTOR_CHECK).intake'))]"
	@echo "[vector-validate] linting with timberio/vector:$(VECTOR_IMAGE_TAG) (the deployed version)"
	@for tier in gateway intake; do \
	 f=$(VECTOR_CHECK); [ "$$tier" = gateway ] || f=$(VECTOR_CHECK).$$tier; \
	 rc=0; out=$$(docker run --rm --tmpfs $(VECTOR_DATA) -v $$f:/etc/vector/vector.yaml:ro \
	  -e SQS_QUEUE_URL=x -e SQS_AK=x -e SQS_SK=x -e KAFKA_USER=x -e KAFKA_PASS=x -e AWS_REGION=us-east-1 -e POD_NAME=x $(VECTOR_ENV_INTERP) \
	  timberio/vector:$(VECTOR_IMAGE_TAG)-distroless-libc validate /etc/vector/vector.yaml 2>&1) || rc=$$?; \
	 if [ "$$rc" -ne 0 ] && [ "$$rc" -ne 78 ]; then \
	   echo "$$out"; \
	   echo "  ⚠ validator did not finish normally on the $$tier config (exit $$rc) — UNMEASURABLE."; \
	   exit 1; \
	 fi; \
	 echo "$$out"; \
	 if grep -qiE "cannot connect to the docker|docker daemon|failed to connect to the docker|permission denied while trying to connect|docker: command not found|error response from daemon" <<<"$$out"; then \
	   echo "  ⚠ could NOT run the validator (docker unavailable) — this is UNMEASURABLE, not a pass."; \
	   echo "     Start docker, or natively:  vector validate $$f"; \
	   exit 1; \
	 fi; \
	 if ! grep -q "Loaded" <<<"$$out"; then \
	   echo "  ⚠ the validator produced no 'Loaded' line — it did not get as far as reading the $$tier config."; \
	   echo "     UNMEASURABLE, not a pass. Output is above."; \
	   exit 1; \
	 fi; \
	 if ! grep -qE "Component configuration|Component errors" <<<"$$out"; then \
	   echo "  ⚠ the validator read the $$tier config and built NO component (no 'Component configuration', no 'Component errors'"; \
	   echo "     line above): no VRL was compiled. UNMEASURABLE, not a pass. A line 'x data_dir ... does not exist' means the"; \
	   echo "     container has no data_dir: this recipe mounts one with --tmpfs $(VECTOR_DATA)."; \
	   exit 1; \
	 fi; \
	 if grep -q "has no consumers" <<<"$$out"; then \
	   echo "  ❌ a component of the $$tier config reaches NO sink — every event it carries is silently discarded."; \
	   echo "     A mapper needs all four: vendor_router route → transform → validate_ocsf.inputs → .dropped DLQ;"; \
	   echo "     an intake listener must reach the normalizer sink through its decision."; \
	   exit 1; \
	 fi; \
	 if grep -q '^x Transform ' <<<"$$out"; then \
	   echo "  ❌ a TRANSFORM of the $$tier config failed to build — this is the VRL compiler talking, and the"; \
	   echo "     pod will CrashLoop on exactly this. The offending component + error span is printed above."; \
	   exit 1; \
	 fi; \
	 echo "  ✅ $$tier topology + VRL compile OK"; \
	 echo "     (sink/source environment checks were SKIPPED — no Kafka CA and no peer tier offline; they are"; \
	 echo "      covered by the rollout gate in verify-deploy, not here)"; \
	 done
	@python3 -c "import yaml; \
	  d=yaml.safe_load(open('$(K8S_DIR)/03-pipeline/vector-sink-configmap.yaml')); \
	  c=yaml.safe_load(d['data']['vector.yaml']); c['data_dir']='$(VECTOR_DATA)'; \
	  yaml.safe_dump(c,open('$(VECTOR_CHECK).sink','w'))"
	@rc=0; out=$$(docker run --rm --tmpfs $(VECTOR_DATA) -v $(VECTOR_CHECK).sink:/etc/vector/vector.yaml:ro \
	  -e KAFKA_USER=x -e KAFKA_PASS=x -e CLICKHOUSE_HOT_PASSWORD=x -e SINK_SOURCE_EPOCH=validation $(VECTOR_ENV_INTERP) \
	  timberio/vector:$(VECTOR_IMAGE_TAG)-distroless-libc validate /etc/vector/vector.yaml 2>&1) || rc=$$?; \
	 if [ "$$rc" -ne 0 ] && [ "$$rc" -ne 78 ]; then \
	   echo "$$out"; \
	   echo "  ⚠ validator did not finish normally (exit $$rc) — UNMEASURABLE."; \
	   exit 1; \
	 fi; \
	 if grep -qiE "unknown field|invalid type|missing field|did you mean|unknown variant" <<<"$$out"; then \
	   echo "$$out"; \
	   echo "  ❌ the SINK config has an option Vector does not accept. It is rejected at parse time,"; \
	   echo "     so vector-sink CrashLoops and nothing writes soc.events_recent. Line is above."; \
	   exit 1; \
	 fi; \
	 if ! grep -q "Loaded" <<<"$$out"; then \
	   echo "$$out"; \
	   echo "  ⚠ the validator never got as far as reading the sink config — UNMEASURABLE, not a pass."; \
	   exit 1; \
	 fi; \
	 if ! grep -qE "Component configuration|Component errors" <<<"$$out"; then \
	   echo "$$out"; \
	   echo "  ⚠ the validator read the sink config and built NO component: no VRL was compiled. UNMEASURABLE, not a pass."; \
	   exit 1; \
	 fi; \
	 if grep -qE '^x Transform |has no consumers' <<<"$$out"; then \
	   echo "$$out"; \
	   echo "  ❌ sink topology/VRL failed to compile."; \
	   exit 1; \
	 fi; \
	 echo "  ✅ sink config parses and VRL compiles"; \
	 echo "     (delivery behaviour itself is a runtime property and is not established here)"
	@python3 -B scripts/tests/vector_sink_fixtures.py > $(VECTOR_CHECK).sink-tests
	@docker run --rm -v $(VECTOR_CHECK).sink-tests:/etc/vector/tests.yaml:ro \
	  -e KAFKA_USER=x -e KAFKA_PASS=x -e CLICKHOUSE_HOT_PASSWORD=x -e SINK_SOURCE_EPOCH=validation $(VECTOR_ENV_INTERP) \
	  timberio/vector:$(VECTOR_IMAGE_TAG)-distroless-libc test /etc/vector/tests.yaml

probe-ollama: ## Curl TORA's local and fallback Ollama endpoints from inside its pod — reachability, not logs.
	$(KUBE) -n $(NS) exec deploy/tora-agent -- sh -c \
	  'echo LOCAL:; curl -sf $$LOCAL_OLLAMA_URL/api/tags | head -c200; \
	   echo; echo FALLBACK:; curl -sf $$FALLBACK_OLLAMA_URL/api/tags | head -c200'

.PHONY: help setup-host fix-host-net teardown-host-full refresh-kubeconfig namespaces secrets secrets-fill \
        rotate-clickhouse-secrets tls-internal intake-ca intake-ca-restore intake-ca-cert intake-tls-issue \
        intake-tls-check deploy-storage deploy-ceph deploy-streaming deploy-pipeline deploy-search \
        deploy-flink build-flink-jobs require-flink-jm deploy-flink-jobs flink-jobs flink-cancel deploy-ai \
        ai-apply llm-backup deploy-feedback deploy-hunts hunt-retro hitl-reconcile deploy-cronjobs up \
        deploy-all verify-deploy trigger-hunt build-agents load-images refresh-images check-images status \
        teardown teardown-all ceph-reset logs-flink logs-tora logs-vera logs-kira logs-vector-gw \
        logs-vector-sink probe-ollama logs-dlq logs-unparsed logs-falco logs-collector vector-validate \
        require-sudo shellflags-status clickhouse-resync-agent-reader k3s-enable-audit check-detections \
        check-vrl-syntax check-fp-fixtures check-hunt-fixtures case-replay case-summary debug-all debug-job \
        prepull-images preflight-host scan agent-status agent-stats reconcile clean-pvc clean-pvc-app \
        hunt-sql-check ollama-wait ollama-pull basalt-pull ollama-status wazuh-verify-collection push-raw-logs \
        gates verify-running-code check-worm-enforced net-baseline crown-jewels tenant-facts-status \
        tenant-facts-get tenant-facts-set falco-driver debug-dataflow smoke-test check-debug-dataflow \
        check-smoke-atomic rebuild incident-test check-incident-test benchmark-cases benchmark-eps
