//go:build !amide_debug

package mem

// debugState does nothing without the amide_debug tag.
type debugState struct{}

func (debugState) init(int)                        {}
func (debugState) allocated(*Arena, uint32)        {}
func (debugState) viewed(*Arena, uint32)           {}
func (debugState) freed(*Arena, uint32)            {}
func (debugState) sites(uint32) (string, []string) { return "", nil }
