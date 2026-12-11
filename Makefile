PYTHON ?= .venv/bin/python
UV ?= uv
MUTMUT ?= "$(PYTHON)" scripts/run_mutmut.py
MUTMUT_RUN_ARGS ?= --max-children 4
WORK_PLANNING_MUTATION_SCOPE := src/magic_glass_box/work_planning.py:src/magic_glass_box/storage/work_planning.py

.PHONY: test lint coverage mutation mutation-clean mutation-work-planning quality dependency-lock dependency-audit candidate-test gate-test integration-test service-sidecar-test live-supervisor live-worker-storage live-remote-appliance live-remote-appliance-ssh live-remote-appliance-execution
.PHONY: require-git

require-git:
	@command -v git >/dev/null 2>&1 || { echo "Git is required for this gate" >&2; exit 2; }

test: require-git
	PYTHONPATH=src "$(PYTHON)" -m unittest discover -s tests -v

lint:
	"$(PYTHON)" -m ruff format --check .
	"$(PYTHON)" -m ruff check .

coverage: require-git
	"$(PYTHON)" -m coverage erase
	PYTHONPATH=src "$(PYTHON)" -m coverage run -m unittest discover -s tests
	"$(PYTHON)" -m coverage report

mutation: require-git
	PYTHONDONTWRITEBYTECODE=1 $(MUTMUT) run $(MUTMUT_RUN_ARGS)
	$(MUTMUT) export-cicd-stats
	"$(PYTHON)" scripts/check_mutation_score.py \
		--stats mutants/mutmut-cicd-stats.json --minimum 80

mutation-clean:
	@if [ -d mutants ]; then find mutants -depth -delete; fi
	@find src tests -depth \( -type d -name __pycache__ -o -path '*/__pycache__/*' \) -delete
	$(MAKE) PYTHON="$(PYTHON)" mutation

mutation-work-planning: require-git
	@if [ -d mutants ]; then find mutants -depth -delete; fi
	@find src tests -depth \( -type d -name __pycache__ -o -path '*/__pycache__/*' \) -delete
	PYTHONDONTWRITEBYTECODE=1 MGB_MUTMUT_ONLY="$(WORK_PLANNING_MUTATION_SCOPE)" \
		$(MUTMUT) run --max-children 1 \
		'magic_glass_box.work_planning.*' \
		'magic_glass_box.storage.work_planning.*'
	MGB_MUTMUT_ONLY="$(WORK_PLANNING_MUTATION_SCOPE)" \
		$(MUTMUT) export-cicd-stats
	"$(PYTHON)" scripts/check_mutation_score.py \
		--stats mutants/mutmut-cicd-stats.json --minimum 80

quality: lint coverage

dependency-lock:
	$(UV) lock --python 3.11
	$(UV) export --frozen --extra development --no-emit-project \
		--format requirements-txt --output-file requirements-development.lock

dependency-audit:
	"$(PYTHON)" -m pip_audit -r requirements-development.lock --disable-pip

candidate-test: require-git
	PYTHONPATH=src "$(PYTHON)" -m unittest tests.test_candidates -v

gate-test: require-git
	PYTHONPATH=src "$(PYTHON)" -m unittest tests.test_integration_gates -v

integration-test: require-git
	PYTHONPATH=src "$(PYTHON)" -m unittest tests.test_integration_queue -v

service-sidecar-test:
	PYTHONPATH=src "$(PYTHON)" -m unittest \
		tests.test_service_sidecars \
		tests.test_service_sidecar_storage \
		tests.test_service_sidecar_service \
		tests.test_live_service_sidecar -v

live-supervisor:
	PYTHONPATH=src "$(PYTHON)" scripts/check_live_supervisor.py

live-worker-storage:
	PYTHONPATH=src "$(PYTHON)" scripts/check_live_worker_storage.py

live-remote-appliance:
	PYTHONPATH=src "$(PYTHON)" scripts/check_remote_runner_appliance.py

live-remote-appliance-ssh:
	PYTHONPATH=src "$(PYTHON)" scripts/check_live_remote_appliance_ssh.py $(M19B_SSH_PROOF_ARGS)

live-remote-appliance-execution:
	PYTHONPATH=src "$(PYTHON)" scripts/check_live_remote_appliance_execution.py $(M19B_EXECUTION_PROOF_ARGS)
