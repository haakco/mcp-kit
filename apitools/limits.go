package apitools

import "sync"

const (
	// MaxRequestBytes is the most a request may hold, unless its Body.MaxBytes says more.
	MaxRequestBytes = 256 << 10
	// MaxReplyBytes is the most a Host may read of an answer.
	MaxReplyBytes = 2 << 20
	// DefaultReadBytes and MaxReadBytes bound the part of an answer that one api_read shows.
	DefaultReadBytes = 32 << 10
	MaxReadBytes     = 128 << 10
	minReadBytes     = 1 << 10
	// CallsAtOnce is how many requests one caller may have open in one process.
	CallsAtOnce = 4
)

// openCalls counts the requests that each caller has open.
type openCalls struct {
	mutex sync.Mutex
	count map[string]int
}

// start takes a place for the caller. Without one it returns false.
func (o *openCalls) start(caller string) (done func(), ok bool) {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if o.count[caller] >= CallsAtOnce {
		return nil, false
	}
	if o.count == nil {
		o.count = map[string]int{}
	}
	o.count[caller]++
	return func() { o.finish(caller) }, true
}

func (o *openCalls) finish(caller string) {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if o.count[caller]--; o.count[caller] <= 0 {
		delete(o.count, caller)
	}
}
