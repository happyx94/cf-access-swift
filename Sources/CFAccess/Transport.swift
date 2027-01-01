import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Holds a task so a cancellation handler can cancel it, even when cancellation comes before the task exists.
final class TaskHandle: Sendable {
    private let state = Locked<(task: URLSessionTask?, cancelled: Bool)>((nil, false))

    func set(_ task: URLSessionTask) {
        let cancelled = state.withLock { s -> Bool in
            s.task = task
            return s.cancelled
        }
        if cancelled { task.cancel() }
    }

    func cancel() {
        state.withLock { s -> URLSessionTask? in
            s.cancelled = true
            return s.task
        }?.cancel()
    }
}

extension URLSession {
    /// `data(for:)` built on the completion-handler API, which every Foundation has. Cancelling the Swift task
    /// cancels the request.
    func accessFetch(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let handle = TaskHandle()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<(Data, HTTPURLResponse), any Error>) in
                let task = dataTask(with: request) { data, response, error in
                    if let error {
                        c.resume(throwing: error)
                    } else if let http = response as? HTTPURLResponse {
                        c.resume(returning: (data ?? Data(), http))
                    } else {
                        c.resume(throwing: URLError(.badServerResponse))
                    }
                }
                handle.set(task)
                task.resume()
            }
        } onCancel: {
            handle.cancel()
        }
    }
}
