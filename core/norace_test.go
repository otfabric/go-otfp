// SPDX-License-Identifier: MIT

//go:build !race

package core

// raceAllocs is what the race detector adds to a Scan's allocations.
const raceAllocs = 0
