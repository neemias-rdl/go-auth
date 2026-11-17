package session

import (
	"errors"
	"fmt"
	"time"
)

var (
	ErrInvalidConfig        = errors.New("session: invalid config")
	ErrNonPositiveDuration  = fmt.Errorf("%w: all durations must be positive", ErrInvalidConfig)
	ErrIdleNotBelowAbsolute = fmt.Errorf("%w: IdleTTL must be less than AbsoluteTTL", ErrInvalidConfig)
	ErrRotateNotBelowIdle   = fmt.Errorf("%w: RotateEvery must be less than IdleTTL", ErrInvalidConfig)
	ErrGraceNotBelowRotate  = fmt.Errorf("%w: RotationGrace must be less than RotateEvery", ErrInvalidConfig)
	ErrTouchNotBelowIdle    = fmt.Errorf("%w: TouchInterval must be less than IdleTTL", ErrInvalidConfig)
)

type Config struct {
	IdleTTL       time.Duration
	AbsoluteTTL   time.Duration
	RotateEvery   time.Duration
	RotationGrace time.Duration
	TouchInterval time.Duration
	Retention     time.Duration
}

var DefaultConfig = Config{
	IdleTTL:       30 * time.Minute,
	AbsoluteTTL:   24 * time.Hour,
	RotateEvery:   15 * time.Minute,
	RotationGrace: 30 * time.Second,
	TouchInterval: time.Minute,
	Retention:     7 * 24 * time.Hour,
}

func (c Config) Validate() error {
	switch {
	case c.IdleTTL <= 0, c.AbsoluteTTL <= 0, c.RotateEvery <= 0,
		c.RotationGrace <= 0, c.TouchInterval <= 0, c.Retention <= 0:
		return ErrNonPositiveDuration
	case c.IdleTTL >= c.AbsoluteTTL:
		return ErrIdleNotBelowAbsolute
	case c.RotateEvery >= c.IdleTTL:
		return ErrRotateNotBelowIdle
	case c.RotationGrace >= c.RotateEvery:
		return ErrGraceNotBelowRotate
	case c.TouchInterval >= c.IdleTTL:
		return ErrTouchNotBelowIdle
	}
	return nil
}
