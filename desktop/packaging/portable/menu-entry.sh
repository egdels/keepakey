#!/bin/sh
# Puts KeepAKey into the menu of the system, with its icon, for this user only:
#   ./menu-entry.sh           after unpacking, and again when the folder was moved
#   ./menu-entry.sh --remove  takes it out again
# KeepAKey runs without it, too.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
folder=${XDG_DATA_HOME:-$HOME/.local/share}/applications
entry=$folder/keepakey-portable.desktop
if [ "${1:-}" = --remove ]; then
    rm -f "$entry"
    echo "Removed: $entry"
    exit 0
fi
case $here in
*[\"\`\$\\%]*) echo "The name of the folder has a character that a menu entry cannot have: $here" >&2; exit 1 ;;
esac
mkdir -p "$folder"
cat >"$entry" <<END
[Desktop Entry]
Type=Application
Name=KeepAKey
Comment=Reads and writes KeePass files
Comment[de]=Liest und schreibt KeePass-Dateien
Exec="$here/bin/KeepAKey"
Icon=$here/lib/KeepAKey.png
Terminal=false
Categories=Utility;
StartupWMClass=de.schliweb.keepakey.desktop.App
END
echo "Made: $entry"
