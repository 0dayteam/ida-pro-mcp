from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


# The implementation ships inside the standalone plugin; importing its package
# here would initialize IDA even for callers that only need the encoder.
_path = Path(__file__).with_name("ida_mcp") / "arm64_branch_patch.py"
_spec = spec_from_file_location("_ida_mcp_arm64_branch_patch", _path)
if _spec is None or _spec.loader is None:
    raise ImportError(f"Could not load ARM64 branch encoder from {_path}")
_module = module_from_spec(_spec)
_spec.loader.exec_module(_module)

assemble_supported_arm64_branch = _module.assemble_supported_arm64_branch

__all__ = ["assemble_supported_arm64_branch"]
