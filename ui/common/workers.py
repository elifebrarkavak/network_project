"""Long operations run in a QThread so that a window never freezes.

A task runs one function. Its result or its exception is delivered to the window as a queued Qt
signal, so the callbacks always run in the GUI thread and may touch widgets. Tasks end by
themselves (network operations have deadlines, `cancel` closes a connection); they are never
terminated by force.
"""

from collections.abc import Callable

from PySide6.QtCore import QObject, QThread, Signal, Slot

SHUTDOWN_WAIT_MS = 20_000


class Task(QThread):
    succeeded = Signal(object)
    failed = Signal(object)

    def __init__(self, function: Callable[[], object], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._function = function

    def run(self) -> None:
        try:
            result = self._function()
        except Exception as error:  # delivered to the window, which shows it
            self.failed.emit(error)
        else:
            self.succeeded.emit(result)


class _Completion(QObject):
    """Lives in the GUI thread, so the signals of a task reach it as queued calls."""

    def __init__(self, group: "TaskGroup", task: Task, on_success, on_failure) -> None:
        super().__init__(group)
        self._group, self._task = group, task
        self._on_success, self._on_failure = on_success, on_failure

    @Slot(object)
    def succeeded(self, result: object) -> None:
        if self._on_success is not None:
            self._on_success(result)

    @Slot(object)
    def failed(self, error: object) -> None:
        if self._on_failure is not None:
            self._on_failure(error)

    @Slot()
    def finished(self) -> None:
        self._group._forget(self._task, self)


class TaskGroup(QObject):
    """The tasks of one window. `changed` is emitted when the number of running tasks changes."""

    changed = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._running: dict[Task, _Completion] = {}

    @property
    def busy(self) -> bool:
        return bool(self._running)

    def run(
        self,
        function: Callable[[], object],
        on_success: Callable[[object], None] | None = None,
        on_failure: Callable[[Exception], None] | None = None,
    ) -> Task:
        task = Task(function)
        completion = _Completion(self, task, on_success, on_failure)
        task.succeeded.connect(completion.succeeded)
        task.failed.connect(completion.failed)
        task.finished.connect(completion.finished)
        self._running[task] = completion
        self.changed.emit()
        task.start()
        return task

    def _forget(self, task: Task, completion: _Completion) -> None:
        self._running.pop(task, None)
        completion.deleteLater()
        task.deleteLater()
        self.changed.emit()

    def shutdown(self, timeout_ms: int = SHUTDOWN_WAIT_MS) -> bool:
        """Wait until every task has ended. Returns False if one is still running."""
        for task in list(self._running):
            if not task.wait(timeout_ms):
                return False
        return True
