package clientservice

import (
	"github.com/buzzmean/veliq/core/gameudp"
)

func (c *Controller) newGameLadder(_ string) *gameudp.Engine {
	newLadder := gameudp.NewLadder
	if c.clubDampingV1 {
		newLadder = gameudp.NewLadderWithExpandedLearning
	}
	e := newLadder(c.games.budget)
	e.SetEndpointScoped()
	return e
}
