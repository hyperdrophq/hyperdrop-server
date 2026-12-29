package servermanagement

import "fmt"

// Package names the Linux package format this copy was installed from,
// "deb", "rpm" or "flatpak", and is empty for every other build. The build sets
// it with -ldflags "-X hyperdrop/servermanagement.Package=<format>" for the
// binary a package holds. The package manager owns a packaged copy's file, so
// that copy never replaces itself: an update arrives as the next package,
// through its package repository.
var Package string

// RepositoryPage is the section of the download page that adds the HyperDrop
// apt or dnf repository, through which the system's own updates install the
// next package.
const RepositoryPage = DownloadPage + "#repository"

// UpgradeCommand is the command that installs the newest package of this
// format from the repository, "" for a format that is not a package.
func UpgradeCommand(format string) string {
	switch format {
	case "deb":
		return "sudo apt update && sudo apt install --only-upgrade hyperdrop-server-management"
	case "flatpak":
		return "flatpak update " + BundleID
	case "rpm":
		return "sudo dnf upgrade --refresh hyperdrop-server-management"
	}
	return ""
}

// PackageKeys are the manifest keys of the Linux packages a release
// carries, beside the standalone archives.
var PackageKeys = []string{"linux-amd64-deb", "linux-arm64-deb", "linux-amd64-rpm", "linux-arm64-rpm"}

// PackageName is the release's file name for the package under key, in
// the naming dpkg and rpm use (name_version-release_arch.deb,
// name-version-release.arch.rpm, the build as the release), and "" for any
// other key.
func PackageName(key, version string, build int) string {
	switch key {
	case "linux-amd64-deb":
		return fmt.Sprintf("hyperdrop-server-management_%s-%d_amd64.deb", version, build)
	case "linux-arm64-deb":
		return fmt.Sprintf("hyperdrop-server-management_%s-%d_arm64.deb", version, build)
	case "linux-amd64-rpm":
		return fmt.Sprintf("hyperdrop-server-management-%s-%d.x86_64.rpm", version, build)
	case "linux-arm64-rpm":
		return fmt.Sprintf("hyperdrop-server-management-%s-%d.aarch64.rpm", version, build)
	}
	return ""
}

// ProgramKeys are the downloads that hold a Server Management program built
// without cgo, the targets build-program.sh builds: the three standalone
// archives and the four Linux packages. The Mac app is not among them: it is
// built with cgo and carries Apple's signature.
var ProgramKeys = []string{"windows-amd64", "linux-amd64", "linux-arm64", "linux-amd64-deb", "linux-arm64-deb", "linux-amd64-rpm", "linux-arm64-rpm"}

// ProgramSignatureName is the release's file name for the signature of the
// program inside the download under key (serversig.SignManagementProgram),
// published beside the downloads. A rebuild of the release's source is
// compared with it: the downloads' own bytes differ from build to build,
// the program inside does not.
func ProgramSignatureName(key, version string, build int) string {
	return fmt.Sprintf("server-management-%s-%d-%s.program.sig", version, build, key)
}
