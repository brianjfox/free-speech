#!/bin/sh
# Runs peddlerd as a launchd agent of the current user: started at login,
# restarted if it fails, stopped for good by `peddlerctl quit`.
#
#   agent.sh print     <peddlerd> <run options>...   show the definition
#   agent.sh install   <peddlerd> <run options>...   install and start it
#   agent.sh uninstall                               stop and remove it
#
# For example:
#   agent.sh install /usr/local/bin/peddlerd --listen 203.0.113.5:47600 \
#       --proxy --allow example.com --stay-awake
#
# This is an agent, not the system service the requirements call for. It
# runs only while this user is logged in, and as this user rather than as
# an account of its own. A service that starts at boot needs an installer
# package signed with a Developer ID.
set -eu

label=com.github.brianjfox.free-speech.peddlerd
plist="$HOME/Library/LaunchAgents/$label.plist"
logs="$HOME/Library/Logs/FreeSpeech"

escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

definition() {
    program=$1
    shift
    case $program in
        /*) ;;
        *) echo "give the full path of peddlerd" >&2; exit 2 ;;
    esac
    [ -x "$program" ] || { echo "$program is not a program" >&2; exit 2; }
    cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$label</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(escape "$program")</string>
        <string>run</string>
PLIST
    for argument in "$@"; do
        printf '        <string>%s</string>\n' "$(escape "$argument")"
    done
    cat <<PLIST
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/>
    </dict>
    <key>ThrottleInterval</key><integer>30</integer>
    <key>ProcessType</key><string>Interactive</string>
    <key>StandardErrorPath</key><string>$(escape "$logs/peddlerd.log")</string>
    <key>StandardOutPath</key><string>$(escape "$logs/peddlerd.log")</string>
</dict>
</plist>
PLIST
}

case ${1:-} in
    print)
        shift
        definition "$@"
        ;;
    install)
        shift
        mkdir -p "$(dirname "$plist")" "$logs"
        definition "$@" > "$plist.new"
        plutil -lint "$plist.new" > /dev/null
        launchctl bootout "gui/$(id -u)/$label" 2> /dev/null || true
        mv "$plist.new" "$plist"
        launchctl bootstrap "gui/$(id -u)" "$plist"
        echo "installed $plist"
        ;;
    uninstall)
        launchctl bootout "gui/$(id -u)/$label" 2> /dev/null || true
        rm -f "$plist"
        echo "removed $plist"
        ;;
    *)
        sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
