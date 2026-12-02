package focus

import "testing"

func TestFocusStackPriorityAndNoBleed(t *testing.T) {
	fs := New()
	if fs.Top() != AreaMain || fs.Depth() != 1 {
		t.Fatalf("expected initial AreaMain depth 1, got %v depth %d", fs.Top(), fs.Depth())
	}

	fs.SetBase(AreaQuick)
	if fs.Top() != AreaQuick {
		t.Fatalf("expected AreaQuick, got %v", fs.Top())
	}

	// Push input, then modal -> Modal must be on top.
	fs.Push(AreaInput)
	fs.Push(AreaModal)
	if fs.Top() != AreaModal {
		t.Fatalf("expected AreaModal on top, got %v", fs.Top())
	}

	// Even if Palette is pushed while Modal is open, Modal stays on top (Modal > Palette).
	fs.Push(AreaPalette)
	if fs.Top() != AreaModal {
		t.Fatalf("expected AreaModal to stay above AreaPalette, got %v", fs.Top())
	}

	// Changing base pane must NOT steal focus from active Modal.
	fs.SetBase(AreaSidebar)
	if fs.Top() != AreaModal {
		t.Fatalf("base change must not bypass modal focus, got %v", fs.Top())
	}

	// Popping Modal reveals Palette, then Input, then underlying Sidebar base.
	fs.Pop()
	if fs.Top() != AreaPalette {
		t.Fatalf("expected AreaPalette after popping modal, got %v", fs.Top())
	}
	fs.Pop()
	if fs.Top() != AreaInput {
		t.Fatalf("expected AreaInput after popping palette, got %v", fs.Top())
	}
	fs.Pop()
	if fs.Top() != AreaSidebar {
		t.Fatalf("expected AreaSidebar base restored, got %v", fs.Top())
	}

	fs.ResetToMain()
	if fs.Top() != AreaMain || fs.Depth() != 1 {
		t.Fatalf("expected reset to AreaMain, got %v depth %d", fs.Top(), fs.Depth())
	}
}
