//go:build shtorm_extended && with_quic

package runtime

import "testing"

func TestSudokuMasterSplitRoundTrip(t *testing.T) {
	master, err := GenerateSudokuMaster()
	if err != nil {
		t.Fatal(err)
	}
	public, err := SudokuPublicKey(master)
	if err != nil {
		t.Fatal(err)
	}
	first, err := SplitSudokuMaster(master)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SplitSudokuMaster(master)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("independent Sudoku splits unexpectedly coincide")
	}
	for _, split := range []string{first, second} {
		if !SudokuSplitMatches(split, master) {
			t.Fatal("split does not match its master")
		}
		derived, err := SudokuSplitPublicKey(split)
		if err != nil || derived != public {
			t.Fatalf("split public key mismatch: %v", err)
		}
	}
}
