# Problem Statement 3 — Go code explanation

## What the program does

```go
package main

import "fmt"

func main() {
    cnp := make(chan func(), 10)

    for i := 0; i < 4; i++ {
        go func() {
            for f := range cnp {
                f()
            }
        }()
    }

    cnp <- func() {
        fmt.Println("HERE1")
    }

    fmt.Println("Hello")
}
```

1. `make(chan func(), 10)` creates a buffered channel that carries values of type `func()` (functions with no parameters and no return values). Its capacity is 10.
2. The `for` loop runs four times and launches four goroutines. Each goroutine is a worker that waits for functions from `cnp`.
3. `for f := range cnp` receives functions from the channel until the channel is closed. Each received function is executed by `f()`.
4. `cnp <- func() { ... }` sends an anonymous function into the channel. Since the channel has buffer capacity, the send succeeds immediately while the buffer has space; it does not wait for a worker to receive it.
5. `fmt.Println("Hello")` prints `Hello`.
6. `main` then returns. Returning from `main` terminates the whole Go process, including all goroutines. The worker may not get scheduled before process termination, so `HERE1` is not guaranteed to print. In the observed execution, main exits before a worker executes the queued function.

## Why four iterations?

The loop starts four independent worker goroutines. This is a simple worker-pool pattern: multiple workers can consume tasks from one shared channel. It does not mean four functions are sent; only one function is sent in this program.

## Why `make(chan func(), 10)`?

- `chan func()` means the channel transports function values.
- `10` is the buffer capacity: up to ten functions can wait in the channel without a receiver.
- A buffered channel decouples producers from workers temporarily. A send blocks only when the buffer is full.
- A channel of functions is useful for task queues, worker pools, deferred jobs, and dispatching callbacks.

## Why is HERE1 not printed?

There is no synchronization that waits for a worker to finish. Sending to a buffered channel only queues the function; it does not wait for execution. `main` prints `Hello` and exits, ending the process before the worker is guaranteed to run.

Strictly speaking, `HERE1` **may or may not** print depending on scheduling; the code has a race in program completion. It is not correct to say it can never print.

## A corrected version

Use a `sync.WaitGroup` to wait for the worker, and close the channel so workers can finish:

```go
package main

import (
    "fmt"
    "sync"
)

func main() {
    cnp := make(chan func(), 10)
    var wg sync.WaitGroup

    for i := 0; i < 4; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for f := range cnp {
                f()
            }
        }()
    }

    cnp <- func() {
        fmt.Println("HERE1")
    }

    close(cnp) // workers finish after the queued function is consumed
    wg.Wait()  // main waits for all four workers to exit
    fmt.Println("Hello")
}
```

This version guarantees that the queued function is processed before `main` returns. The output order is `HERE1` followed by `Hello`.

## Key interview takeaway

The code demonstrates goroutines, a buffered channel carrying functions, and a basic worker pool. The missing piece is lifecycle synchronization: a producer must coordinate with workers (for example using `WaitGroup`, channel closure, or another completion signal) before `main` exits.
