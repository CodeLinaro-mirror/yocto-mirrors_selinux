#!/bin/bash
trap "" TERM
context=`id -Z | secon -t -l -P`
export TITLE="Sandbox $context -- `grep ^#TITLE: ~/.sandboxrc | /usr/bin/cut -b8-80`"
[ -z "$1" ] && export WAYLAND_NATIVE="no" || export WAYLAND_NATIVE="$1"
[ -z "$2" ] && export SCREENSIZE="1000x700" || export SCREENSIZE="$2"
[ -z "$3" ] && export DPI="96" || export DPI="$3"
trap "exit 0" HUP

# Write the standard input to the file $2 with the mode $1, less the umask.
# The file is written under a new name and moved into place, so that a
# symbolic link at its name, which a program of an earlier sandbox with this
# home directory may have left there, is replaced and not followed.
write_file() {
    local mode tmp
    mode=`printf %o $(( $1 & ~0$(umask) ))`
    tmp=`mktemp "$2.XXXXXX"` || return 1
    cat > "$tmp" && chmod "$mode" "$tmp" && mv -fT "$tmp" "$2" && return 0
    rm -f "$tmp"
    return 1
}

mkdir -p ~/.config/openbox
write_file 0666 ~/.config/openbox/rc.xml << EOF
<openbox_config xmlns="http://openbox.org/3.4/rc"
		xmlns:xi="http://www.w3.org/2001/XInclude">
<applications>
  <application class="*">
    <decor>no</decor>
    <desktop>all</desktop>
    <maximized>yes</maximized>
  </application>
</applications>
</openbox_config>
EOF

if [ "$WAYLAND_NATIVE" == "no" ]; then
    XAUTH=`mktemp ~/.Xauthority.XXXXXX` || exit 1
    trap 'rm -f "$XAUTH"' EXIT
    { printf '\377\377\0\0\0\0\0\022MIT-MAGIC-COOKIE-1\0\020' &&
      head -c 16 /dev/urandom; } > "$XAUTH" || exit 1
    if [ -z "$WAYLAND_DISPLAY" ]; then
        DISPLAY_COMMAND='/usr/bin/Xephyr -resizeable -title "$TITLE" -terminate -screen $SCREENSIZE -dpi $DPI -nolisten tcp -auth "$XAUTH" -displayfd 5 5>&1 2>/dev/null'
    else
        DISPLAY_COMMAND='/usr/bin/Xwayland -terminate -dpi $DPI -retro -geometry $SCREENSIZE -decorate -auth "$XAUTH" -displayfd 5 5>&1 2>/dev/null'
    fi
    eval $DISPLAY_COMMAND | while read D; do
        export DISPLAY=:$D
        # Only for the clients of the new server: the server is itself a
        # client of the user's display and must not present this cookie there.
        export XAUTHORITY=$XAUTH
        write_file 0777 ~/seremote << __EOF
#!/bin/bash -x
export DISPLAY=$DISPLAY
export XAUTHORITY="$XAUTHORITY"
export WAYLAND_DISPLAY=$WAYLAND_DISPLAY
"\$@"
__EOF
        /usr/share/sandbox/start $HOME/.sandboxrc
        export EXITCODE=$?
        kill -TERM 0
        break
    done
else
    /usr/share/sandbox/start $HOME/.sandboxrc
fi
exit 0
