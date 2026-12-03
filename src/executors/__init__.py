from src.executors.base import Executor, ExecutorError
from src.executors.dry_run import DryRunExecutor


def build_executor(mode: str) -> Executor:
    if mode == "dry-run":
        return DryRunExecutor()
    raise ValueError(f"Modo de executor desconhecido: '{mode}'")


__all__ = ["DryRunExecutor", "Executor", "ExecutorError", "build_executor"]
