package kbuildpackage

import "testing"

func TestModuleKeyPreservesFedoraSplit(t *testing.T) {
	for _, tt := range []struct {
		pkg, raw, key, role string
	}{
		{"kernel-modules-core", "kernel/fs/smb/client/cifs.ko.xz", "kernel/fs/smb/client/cifs.ko", "standard-split"},
		{"kernel-modules-internal", "internal/drivers/gpu/drm/amd/amdgpu/../amdxcp/amdxcp.ko.xz", "kernel/drivers/gpu/drm/amd/amdxcp/amdxcp.ko", "koji-internal"},
		{"kernel-modules-extra", "kernel/net/file", "", ""},
	} {
		key, role := moduleKey(tt.pkg, tt.raw)
		if key != tt.key || role != tt.role {
			t.Errorf("moduleKey(%q, %q) = (%q, %q), want (%q, %q)", tt.pkg, tt.raw, key, role, tt.key, tt.role)
		}
	}
}
