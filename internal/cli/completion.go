package cli

import (
	"fmt"
	"strings"
)

func runCompletion(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: taildoc completion <bash|zsh|fish|powershell>")
	}
	var script string
	switch args[0] {
	case "bash":
		script = bashCompletion
	case "zsh":
		script = zshCompletion
	case "fish":
		script = fishCompletion
	case "powershell", "pwsh":
		script = powershellCompletion
	default:
		return usageErrorf("unknown shell %q (want bash, zsh, fish, or powershell)", args[0])
	}
	fmt.Print(strings.TrimSpace(script) + "\n")
	return nil
}

const bashCompletion = `# taildoc shell completion for bash
_taildoc() {
  local cur="${COMP_WORDS[COMP_CWORD]}" command="${COMP_WORDS[1]}"
  local commands="auth inventory audit explain find show snapshot diff plan tighten graph history ui doctor watch completion help version"
  case "$command" in
    auth) COMPREPLY=( $(compgen -W "login status logout" -- "$cur") ) ;;
    completion) COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") ) ;;
    audit) COMPREPLY=( $(compgen -W "--output --fail-on --snapshot --only --exclude --list-checks" -- "$cur") ) ;;
    find|show) COMPREPLY=( $(compgen -W "--snapshot" -- "$cur") ) ;;
    graph) COMPREPLY=( $(compgen -W "--format --output --snapshot" -- "$cur") ) ;;
    history) COMPREPLY=( $(compgen -W "--db --record --snapshot --limit --since --status --severity --check --output --prune" -- "$cur") ) ;;
    diff) COMPREPLY=( $(compgen -W "--impact --output --source --destination --port --proto" -- "$cur") ) ;;
    plan) COMPREPLY=( $(compgen -W "--snapshot --policy --output --source --destination --port --proto --fail-on" -- "$cur") ) ;;
    tighten) COMPREPLY=( $(compgen -W "--days --snapshot --flows --output" -- "$cur") ) ;;
    explain) COMPREPLY=( $(compgen -W "--snapshot --proto --json --exit-code" -- "$cur") ) ;;
    inventory) COMPREPLY=( $(compgen -W "--snapshot --output" -- "$cur") ) ;;
    ui) COMPREPLY=( $(compgen -W "--snapshot" -- "$cur") ) ;;
    doctor) COMPREPLY=( $(compgen -W "--check-api --collect" -- "$cur") ) ;;
    watch) COMPREPLY=( $(compgen -W "--interval --once" -- "$cur") ) ;;
    snapshot) COMPREPLY=( $(compgen -W "--output" -- "$cur") ) ;;
    *) COMPREPLY=( $(compgen -W "$commands" -- "$cur") ) ;;
  esac
}
complete -F _taildoc taildoc`

const zshCompletion = `#compdef taildoc
_taildoc() {
  local -a commands
  commands=(
    'auth:connect to a tailnet'
    'inventory:show tailnet inventory'
    'audit:analyze tailnet configuration'
    'explain:explain a policy path'
    'find:search tailnet resources'
    'show:show resource details'
    'snapshot:save a snapshot'
    'diff:compare snapshots'
    'plan:preview a replacement policy offline'
    'tighten:propose smaller rules from observed traffic'
    'graph:render grant relationships'
    'history:show finding history'
    'ui:open terminal dashboard'
    'doctor:check local setup and API readiness'
    'watch:follow inventory changes'
    'completion:generate shell completion'
    'help:show help'
    'version:show version'
  )
  if (( CURRENT == 2 )); then
    _describe -t commands 'taildoc command' commands
    return
  fi
  case $words[2] in
    auth) _values 'auth command' login status logout ;;
    completion) _values 'shell' bash zsh fish powershell ;;
    audit) _arguments '--output[format]:format:(text json sarif markdown)' '--fail-on[severity]:severity:(info low medium high)' '--snapshot[snapshot file]:file:_files' '--only[checks to run]:checks:' '--exclude[checks to skip]:checks:' '--list-checks[list checks]' ;;
    find|show|ui) _arguments '--snapshot[snapshot file]:file:_files' ;;
    graph) _arguments '--format[format]:format:(mermaid dot)' '--output[output file]:file:_files' '--snapshot[snapshot file]:file:_files' ;;
    diff) _arguments '--impact[compare effective access]' '--output[format]:format:(text json)' '--source[source device]:device:' '--destination[destination device]:device:' '--port[destination port]:port:' '--proto[protocols]:protocols:' '*:snapshot file:_files' ;;
    plan) _arguments '--snapshot[baseline snapshot]:file:_files' '--policy[replacement HuJSON policy]:file:_files' '--output[format]:format:(text json)' '--source[source device]:device:' '--destination[destination device]:device:' '--port[destination port]:port:' '--proto[protocols]:protocols:' '--fail-on[fail on conditions]:conditions:' ;;
    tighten) _arguments '--days[days of logs]:days:' '--snapshot[snapshot file]:file:_files' '--flows[saved flow logs]:file:_files' '--output[format]:format:(text json policy)' ;;
    explain) _arguments '--snapshot[snapshot file]:file:_files' '--proto[protocol]:protocol:(tcp udp sctp icmp)' '--json[JSON output]' '--exit-code[exit by verdict]' ;;
    inventory) _arguments '--snapshot[snapshot file]:file:_files' '--output[format]:format:(text json)' ;;
    snapshot) _arguments '--output[output file]:file:_files' ;;
    history) _arguments '--db[database path]:file:_files' '--record[record audit]' '--snapshot[snapshot file]:file:_files' '--limit[run limit]:number:' '--since[start timestamp]:timestamp:' '--status[lifecycle]:status:(new ongoing resolved reopened)' '--severity[severity]:severity:(high medium low info)' '--check[audit check]:check:' '--output[format]:format:(text json)' '--prune[keep newest runs]:number:' ;;
    doctor) _arguments '--check-api[verify credentials with API]' '--collect[exercise live collection]' ;;
    watch) _arguments '--interval[refresh interval]:duration:' '--once[print baseline and exit]' ;;
  esac
}
_taildoc "$@"`

const fishCompletion = `# taildoc shell completion for fish
complete -c taildoc -f
complete -c taildoc -n '__fish_use_subcommand' -a 'auth inventory audit explain find show snapshot diff plan tighten graph history ui doctor watch completion help version'
complete -c taildoc -n '__fish_seen_subcommand_from auth' -a 'login status logout'
complete -c taildoc -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish powershell'
complete -c taildoc -n '__fish_seen_subcommand_from audit' -l output -a 'text json sarif markdown'
complete -c taildoc -n '__fish_seen_subcommand_from audit' -l fail-on -a 'info low medium high'
complete -c taildoc -n '__fish_seen_subcommand_from audit find show graph ui history inventory explain plan tighten' -l snapshot -r
complete -c taildoc -n '__fish_seen_subcommand_from tighten' -l days -r
complete -c taildoc -n '__fish_seen_subcommand_from tighten' -l flows -r
complete -c taildoc -n '__fish_seen_subcommand_from tighten' -l output -a 'text json policy'
complete -c taildoc -n '__fish_seen_subcommand_from plan' -l policy -r
complete -c taildoc -n '__fish_seen_subcommand_from graph' -l format -a 'mermaid dot'
complete -c taildoc -n '__fish_seen_subcommand_from graph snapshot' -l output -r
complete -c taildoc -n '__fish_seen_subcommand_from history' -l db -r
complete -c taildoc -n '__fish_seen_subcommand_from history' -l record
complete -c taildoc -n '__fish_seen_subcommand_from doctor' -l check-api
complete -c taildoc -n '__fish_seen_subcommand_from doctor' -l collect
complete -c taildoc -n '__fish_seen_subcommand_from watch' -l interval -r
complete -c taildoc -n '__fish_seen_subcommand_from watch' -l once
complete -c taildoc -n '__fish_seen_subcommand_from history diff inventory plan' -l output -a 'text json'
complete -c taildoc -n '__fish_seen_subcommand_from history' -l limit -r
complete -c taildoc -n '__fish_seen_subcommand_from history' -l since -r
complete -c taildoc -n '__fish_seen_subcommand_from history' -l status -a 'new ongoing resolved reopened'
complete -c taildoc -n '__fish_seen_subcommand_from history' -l severity -a 'high medium low info'
complete -c taildoc -n '__fish_seen_subcommand_from history' -l check -r
complete -c taildoc -n '__fish_seen_subcommand_from diff' -l impact
complete -c taildoc -n '__fish_seen_subcommand_from diff plan' -l source -r
complete -c taildoc -n '__fish_seen_subcommand_from diff plan' -l destination -r
complete -c taildoc -n '__fish_seen_subcommand_from diff plan' -l port -r
complete -c taildoc -n '__fish_seen_subcommand_from diff explain plan' -l proto -r
complete -c taildoc -n '__fish_seen_subcommand_from explain' -l json
complete -c taildoc -n '__fish_seen_subcommand_from explain' -l exit-code
complete -c taildoc -n '__fish_seen_subcommand_from plan' -l fail-on -a 'gained lost uncertain unknown tests'
complete -c taildoc -n '__fish_seen_subcommand_from history' -l prune -r
complete -c taildoc -n '__fish_seen_subcommand_from audit' -l only -r
complete -c taildoc -n '__fish_seen_subcommand_from audit' -l exclude -r
complete -c taildoc -n '__fish_seen_subcommand_from audit' -l list-checks
`

const powershellCompletion = `# taildoc shell completion for PowerShell
Register-ArgumentCompleter -Native -CommandName taildoc, taildoc.exe -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $commands = 'auth inventory audit explain find show snapshot diff plan tighten graph history ui doctor watch completion help version'
  $arguments = @{
    auth = 'login status logout'
    completion = 'bash zsh fish powershell'
    help = $commands
    audit = '--output --fail-on --snapshot --only --exclude --list-checks'
    find = '--snapshot'
    show = '--snapshot'
    ui = '--snapshot'
    graph = '--format --output --snapshot'
    history = '--db --record --snapshot --limit --since --status --severity --check --output --prune'
    diff = '--impact --output --source --destination --port --proto'
    plan = '--snapshot --policy --output --source --destination --port --proto --fail-on'
    tighten = '--days --snapshot --flows --output'
    explain = '--snapshot --proto --json --exit-code'
    inventory = '--snapshot --output'
    doctor = '--check-api --collect'
    watch = '--interval --once'
    snapshot = '--output'
  }
  $values = @{
    'audit --output' = 'text json sarif markdown'
    'audit --fail-on' = 'info low medium high'
    'graph --format' = 'mermaid dot'
    'history --output' = 'text json'
    'history --status' = 'new ongoing resolved reopened'
    'history --severity' = 'high medium low info'
    'diff --output' = 'text json'
    'plan --output' = 'text json'
    'tighten --output' = 'text json policy'
    'plan --fail-on' = 'gained lost uncertain unknown tests'
    'inventory --output' = 'text json'
    'explain --proto' = 'tcp udp sctp icmp'
  }
  # Words before the one being completed, without the program name.
  $words = @($commandAst.CommandElements | Select-Object -Skip 1 |
    Where-Object { $_.Extent.EndOffset -lt $cursorPosition } | ForEach-Object { $_.Extent.Text })
  if ($words.Count -eq 0) {
    $candidates = $commands
  } else {
    $candidates = $values["$($words[0]) $($words[-1])"]
    # Offering nothing lets PowerShell complete file names after flags like --snapshot.
    if (-not $candidates -and ($words[-1] -notlike '--*' -or $wordToComplete -like '-*')) {
      $candidates = $arguments[$words[0]]
    }
  }
  "$candidates".Split(' ') | Where-Object { $_ -and $_ -like "$wordToComplete*" } |
    ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}`
