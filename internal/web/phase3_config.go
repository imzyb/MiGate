package web

import (
	"path/filepath"

	"github.com/imzyb/MiGate/internal/paths"
)

func panelConfigPath(configDirectory string) string {
	return filepath.Join(configDirectory, filepath.Base(paths.PanelConfig))
}
