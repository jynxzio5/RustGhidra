#!/bin/sh
# Adds rustGhidra to the applications menu, for this user only. Run it again after moving the folder.
set -e
folder=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
data=${XDG_DATA_HOME:-$HOME/.local/share}
mkdir -p "$data/applications" "$data/icons/hicolor/256x256/apps"
cp "$folder/icon.png" "$data/icons/hicolor/256x256/apps/rustghidra.png"
rm -f "$data/icons/hicolor/scalable/apps/rustghidra.svg" # the icon of versions up to 0.1.5
# In a quoted Exec line these characters need a backslash, and backslashes are read twice.
program=$(printf '%s' "$folder/rustghidra" | sed 's/\\/\\\\\\\\/g; s/["`$]/\\\\&/g; s/%/%%/g')
cat > "$data/applications/rustghidra.desktop" <<END
[Desktop Entry]
Type=Application
Name=rustGhidra
Comment=Read and change compiled programs
Exec="$program"
Icon=rustghidra
Terminal=false
Categories=Development;Debugger;
StartupWMClass=rustghidra
END
echo "rustGhidra is in the applications menu now."
