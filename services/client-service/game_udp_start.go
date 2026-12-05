package clientservice

import (
	"time"

	"github.com/buzzmean/veliq/core/gameudp"
)

func (c *Controller) newGameLadder(_ string) *gameudp.Engine {
	newLadder := gameudp.NewLadder
	if c.clubDampingV1 {
		newLadder = gameudp.NewLadderWithExpandedLearning
	}
	e := newLadder(c.games.budget)
	if c.Engine != nil && c.Engine.GameQoS != nil {
		e.OnGameActivity = c.Engine.GameQoS.GameActivity
	}
	if c.silentEnabled {
		previous := e.OnGameActivity
		e.OnGameActivity = func(at time.Time) {
			c.lastSilentGame.Store(time.Now().UnixNano())
			if previous != nil {
				previous(at)
			}
		}
	}
	e.SetEndpointScoped()
	return e
}
