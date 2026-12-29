// Package browser starts the Chrome or Chromium that is installed on the computer as the window of ritueel, keeps it in
// hand while it runs, and removes its files at the end. It works on Linux only.
//
// # Which browser
//
// [Find] takes the program itself from the places where the packages of the system put it. The file and every folder above
// it belong to root, and nobody else can write to them, so no other program of the person has changed it. A snap and a
// flatpak are refused: they cannot use a folder that ritueel gives them.
//
// # What it gets
//
// [Start] gives it a new empty profile, a home folder and a folder for temporary files, all in one folder under
// /run/user/UID, which the system keeps in memory and not on a disk. [Browser.Stop] removes it. After a ritueel that was
// killed the folder stays until the next start, which deletes it only when it carries the mark of ritueel and no run holds
// its lock.
//
// In memory does not mean never on a disk. On a computer with swap the kernel can write files of this folder there, and a
// small crash file of the browser, which holds a piece of its memory, can be one of them. The checks below are about the
// memory of the processes and not about these files.
//
// The browser gets the few environment variables that a window needs, and no others. It gets no address of a server: its
// name lookups fail, it uses no proxy, and WebRTC may send nothing past a proxy.
//
// # The channel
//
// ritueel and the browser speak over two socket pairs, as the descriptors 3 and 4 of the browser. There is no port. It is
// a socket and never a pipe: Linux lets another program of the same person open a pipe through /proc, and refuses that for
// a socket. The channel is the client of package devtools. When it is cut, the browser ends itself.
//
// # Swap and core files
//
// The limit of core files is 0 before the browser starts, and the browser inherits it. A kernel that gives core dumps to a
// program ignores that limit, so such a computer gets a [*Refusal], unless the program is systemd-coredump, which keeps to
// the limit itself. Chrome still writes small crash files into its home folder, which goes at the end.
//
// [Browser.Protect] says whether the memory of every process of the browser stays out of swap. Either the computer has no
// swap, or each process is in a control group that cannot swap. Chrome moves itself into a group of its own when it
// starts, so the limit is set on that group afterwards. The caller asks Protect before it shows a field for a secret, and
// again and again while the field is there.
package browser
