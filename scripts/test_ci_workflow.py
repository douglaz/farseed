"""The CI workflow runs every required check, read without a YAML library."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parent.parent
BROWSER = ('CHROME="$(command -v google-chrome)"', 'TMPDIR="${RUNNER_TEMP:-${TMPDIR:?}}"')


def steps(text):
    """Read the step fields used by these workflows in their plain layout."""
    jobs, job, step, block = {}, None, None, False
    for line in text[text.index('\njobs:\n') + 7:].splitlines():
        indent = len(line) - len(line.lstrip())
        if not line.strip() or (line.lstrip().startswith('#') and not (block and indent >= 10)):
            continue
        if indent == 2:
            job = jobs.setdefault(line.strip().removesuffix(':'), [])
            step, block = None, False
        elif indent == 6 and line.startswith('      - '):
            step, block = {}, False
            job.append(step)
        if step is None or indent < 6:
            continue
        if block and indent >= 10:
            step['run'] += line[10:] + '\n'
            continue
        block = False
        field = re.match(r'(?:      - |        )(name|if|uses|run|working-directory): (.*)$', line)
        if field:
            block = field[1] == 'run' and field[2] == '|'
            step[field[1]] = '' if block else re.sub(r' # .*$', '', field[2])
    return jobs


def commands(step):
    return [line.strip() for line in step.get('run', '').splitlines()]


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / '.github/workflows/ci.yml').read_text()
        self.jobs = steps(self.text)

    def find(self, job, command, condition=None):
        """The index of the one step that runs `command` as a whole line, maybe after assignments."""
        pattern = re.compile(r'(?:[A-Z]+="[^ ]*(?: -v google-chrome\)")? )*' + re.escape(command))
        found = [index for index, step in enumerate(self.jobs[job])
                 if any(pattern.fullmatch(line) for line in commands(step))]
        self.assertEqual(len(found), 1, f'{job}: {command}')
        self.assertEqual(self.jobs[job][found[0]].get('if'), condition, command)
        return found[0]

    def test_build_job_checks_the_workspace_and_the_relay(self):
        self.assertEqual(list(self.jobs), ['spec-checks', 'build', 'macos', 'advisories', 'web'])
        for command in ('cargo fmt --check', 'cargo clippy --locked --all-targets -- -D warnings',
                        'cargo clippy --locked -p farseed-relay --all-targets -- -D warnings'):
            self.find('build', command)
        for command in ('cargo test --locked poc', 'cargo test --locked --lib allocation',
                        'cargo test --locked --lib dispatch',
                        'cargo test --locked --lib pins',
                        'cargo test --locked -p tau-web-lean', 'cargo test --locked -p farseed-relay'):
            self.find('build', command, "${{ github.event_name != 'workflow_dispatch' }}")
        self.find('build', 'cargo test --locked', "${{ github.event_name == 'workflow_dispatch' }}")

    def test_macos_job_builds_and_tests_the_relay(self):
        self.assertIn('  macos:\n    runs-on: macos-latest\n', self.text)
        for command in ('cargo clippy --locked -p farseed-relay --all-targets -- -D warnings',
                        'cargo test --locked -p farseed-relay', 'target/debug/farseed-relay --version'):
            self.find('macos', command)

    def test_advisory_job_scans_the_lock_file_at_the_pinned_snapshot(self):
        fetch = self.find('advisories', 'git -C "$RUNNER_TEMP/advisory-db" checkout --quiet --detach "$commit"')
        scan = self.find('advisories', 'python3 -B scripts/check-advisories.py --db "$RUNNER_TEMP/advisory-db"')
        self.assertLess(fetch, scan)
        self.assertIn("commit=$(cut -d' ' -f1 scripts/advisory-db.pin)", commands(self.jobs['advisories'][fetch]))

    def test_web_job_runs_the_release_check_quick_and_full_at_a_checkpoint(self):
        step = self.jobs['web'][self.find('web', 'node scripts/check-m14-release.mjs --quick')]
        self.assertIn('node scripts/check-m14-release.mjs', commands(step))
        self.assertIn('if [ "$GITHUB_EVENT_NAME" = workflow_dispatch ]; then', commands(step))
        self.assertLess(self.find('web', 'node scripts/check-m13-onboarding.mjs'), self.jobs['web'].index(step))
        nix = [step for step in self.jobs['web'] if step.get('uses', '').startswith('cachix/install-nix-action@')]
        self.assertEqual([step.get('if') for step in nix], [None], 'Nix is installed on every run, for the static relay')

    def test_web_job_runs_every_page_lab_and_distribution_check(self):
        for command in ('scripts/check-adr-0024.sh', 'cargo run --locked -p tracer -- check-absence dist/served',
                        'cargo run --locked -p tracer -- check-csp dist/served'):
            self.find('web', command)
        for command in ('node scripts/check-served-network.mjs', 'node scripts/check-format-refusal.mjs',
                        'node scripts/check-provisioning.mjs fixed',
                        'node scripts/check-provisioning.mjs restored-rental',
                        'node scripts/check-task-card.mjs', 'node scripts/check-m5-flows.mjs', 'node scripts/check-serve-options.mjs',
                        'node scripts/check-m2-ui.mjs', 'scripts/dev-lab.sh smoke', 'node scripts/check-m5-bundle.mjs',
                        'node scripts/check-m6-distros.mjs', 'node scripts/check-m7-relay-ops.mjs',
                        'node scripts/check-m8-day2-fleet.mjs', 'node scripts/check-m9-release.mjs',
                        'node scripts/check-m10-restore.mjs', 'node scripts/check-m11-health-rollback.mjs',
                        'node scripts/check-m12-devices-offline.mjs', 'node scripts/check-v1-voice.mjs',
                        'node scripts/check-m13-onboarding.mjs'):
            step = self.jobs['web'][self.find('web', command)]
            for setting in BROWSER:
                self.assertIn(setting, step['run'], command)

    def test_checks_run_after_what_they_need(self):
        order = [self.find('web', command) for command in (
            'scripts/build-web.sh served', 'scripts/tracer.sh targeted TAU_TRACER_HOLD_CASE=drop',
            'node scripts/check-format-refusal.mjs',
            'node scripts/check-serve-options.mjs',
            "python3 -B -m unittest discover -s scripts -p 'test_*.py'", 'cargo build --locked -p farseed-relay',
            'scripts/dev-lab.sh smoke', 'node scripts/check-m5-bundle.mjs', 'node scripts/check-m6-distros.mjs',
            'node scripts/check-m7-relay-ops.mjs', 'node scripts/check-m8-day2-fleet.mjs',
            'node scripts/check-m9-release.mjs', 'node scripts/check-m10-restore.mjs',
            'node scripts/check-m11-health-rollback.mjs', 'node scripts/check-m12-devices-offline.mjs',
            'python3 scripts/voice_assets.py --offline', 'node scripts/check-v1-voice.mjs', 'node scripts/check-m13-onboarding.mjs')]
        self.assertEqual(order, sorted(order))
        prepare = 'for distro in debian ubuntu arch; do scripts/dev-lab.sh prepare --distro "$distro"; done'
        self.assertLess(self.find('web', prepare), self.find('web', 'scripts/dev-lab.sh smoke'))

    def test_no_check_can_be_ignored_and_every_script_exists(self):
        self.assertNotIn('continue-on-error', self.text)
        for step in (step for job in self.jobs.values() for step in job):
            self.assertNotIn('|| true', step.get('run', ''))
            for script in re.findall(r'\bscripts/[\w.-]+', step.get('run', '')):
                self.assertTrue((ROOT / script).is_file(), script)

    def test_confinement_workflow_reports_failures(self):
        workflow = (ROOT / '.github/workflows/confinement.yml').read_text()
        self.assertNotIn('continue-on-error', workflow)
        checks = steps(workflow)['confinement']
        self.assertTrue(checks[1].get('uses', '').startswith('cachix/install-nix-action@'))
        self.assertEqual([(step.get('if'), step['run']) for step in checks
                          if step.get('working-directory') == 'spec'], [
            (None, 'nix develop --command bash tools/check-all.sh'),
            (None, 'nix develop --command python3 -m unittest discover -s tools/tests -v'),
            (None, 'nix develop --command bash tools/check-controls.sh'),
        ])
        self.assertEqual(checks[-1]['run'], 'python3 formal/check.py')
        self.assertNotIn('if', checks[-1])


if __name__ == '__main__':
    unittest.main()
