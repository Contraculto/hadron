package drive

import "context"

// xferAcquireBlock takes one client-wide block transfer slot (c.blockSem).
// Always interruptible by ctx cancellation; nil blockSem (hand-built test
// clients) is a no-op. Pair every successful acquire with xferReleaseBlock.
func (c *Client) xferAcquireBlock(ctx context.Context) error {
	if c == nil || c.blockSem == nil {
		return nil
	}
	select {
	case c.blockSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) xferReleaseBlock() {
	if c == nil || c.blockSem == nil {
		return
	}
	<-c.blockSem
}
