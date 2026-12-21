package updater

import (
	"fmt"
	"strings"
	"testing"
)

func TestCoreBaseName(t *testing.T) {
	fmt.Println("Core base name =", DefaultCoreUpdater.CoreBaseName())
}

func TestUpdateURLsUseWithAtRelease(t *testing.T) {
	const expectedReleaseBase = "https://github.com/jieluojun/mihomo/releases/latest/download/"
	const expectedAlphaBase = "https://github.com/jieluojun/mihomo/releases/download/Prerelease-Alpha/"

	if baseReleaseURL != expectedReleaseBase || versionReleaseURL != expectedReleaseBase+"version.txt" {
		t.Fatalf("the release channel must follow this fork's official releases: release=%q version=%q", baseReleaseURL, versionReleaseURL)
	}
	if baseAlphaURL != expectedAlphaBase || versionAlphaURL != expectedAlphaBase+"version.txt" {
		t.Fatalf("the alpha channel must follow this fork's rolling release: alpha=%q version=%q", baseAlphaURL, versionAlphaURL)
	}

	// 任何通道都不许退回上游仓库，否则面板里点一次更新就把带补丁的内核换掉了。
	for _, u := range []string{baseReleaseURL, versionReleaseURL, baseAlphaURL, versionAlphaURL} {
		if !strings.HasPrefix(u, "https://github.com/jieluojun/mihomo/") {
			t.Fatalf("update channel points outside this fork: %q", u)
		}
	}
}
