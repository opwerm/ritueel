// Package owners keeps the list of owners and cards in the person's own folder (record 0020), and the small file of a
// plan that is not finished (record 0028).
//
// The list is ~/.config/ritueel/list.json. It holds the name of each owner, the folders of the owner's bundles, a name on
// GitHub, and the name and colour of each card by its serial number. A new owner gets the folder
// ~/.local/share/ritueel/<owner>/, and each bundle a folder of its own in it. The plan that is not finished is plan.json in
// the folder of the owner.
//
// Nothing rests on either file. The list helps to find a bundle, and the bundle is right where the two differ. The types
// have no member for a secret, or for the place of a locked key file or of a revocation file, and a reader refuses a member
// that it does not know. The file of a plan holds no serial number of a card either.
//
// A [Store] gets the home folder from its caller. The package asks no environment for it, so a test never reaches the real
// one. Between the home folder and these two files no link is followed. Owner and mode are checked for the file and for
// ritueel's own folders only (~/.config/ritueel, ~/.local/share/ritueel and the folder of an owner), not for the folders
// above them. A file is written whole under another name and then takes the place of the
// old one, so a reader sees the old list or the new one. A list or a plan is written back only when the file is still the one
// that was read: of two programs that change it at the same time, the second gets [ErrChanged].
//
// A list that is lost or damaged is built again with [Store.Rebuild], which writes nothing, and [Store.Restore] keeps the
// damaged file under another name before it writes the new list.
package owners
