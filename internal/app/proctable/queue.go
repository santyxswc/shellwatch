/*
 * @file queue.go
 * @brief Intrusive ordered list that says what to give up first when a bound is reached.
 * @author Santiago Caicedo
 */

package proctable

// item is the place of a value in a queue. It lives inside the value, so that
// moving a value between queues allocates nothing.
type item[T any] struct {
	prev, next *item[T]
	in         *queue[T]
	owner      T
}

// queue keeps items in the order they were pushed: the front is the oldest.
type queue[T any] struct {
	front, back *item[T]
}

// push moves an item to the back of q, taking it out of the queue it was in.
func (q *queue[T]) push(it *item[T]) {
	it.unlink()
	it.in = q
	it.prev = q.back
	if q.back != nil {
		q.back.next = it
	} else {
		q.front = it
	}
	q.back = it
}

// unlink takes the item out of its queue, if it is in one.
func (it *item[T]) unlink() {
	q := it.in
	if q == nil {
		return
	}
	if it.prev != nil {
		it.prev.next = it.next
	} else {
		q.front = it.next
	}
	if it.next != nil {
		it.next.prev = it.prev
	} else {
		q.back = it.prev
	}
	it.prev, it.next, it.in = nil, nil, nil
}
