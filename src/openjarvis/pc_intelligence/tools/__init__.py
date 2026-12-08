"""PC Intelligence tools package."""

from openjarvis.pc_intelligence.tools.apps import (
    OpenAppTool,
    OpenPathTool,
    OpenWebsiteTool,
)
from openjarvis.pc_intelligence.tools.document import (
    AnalyzeLogFileTool,
    ReadDocumentTool,
    SearchDocumentsTool,
    SummarizeDocumentTool,
)
from openjarvis.pc_intelligence.tools.filesystem import (
    FindDuplicateFilesTool,
    FindFileTool,
    FindFolderTool,
    FindLargeFilesTool,
    GetDirectoryTreeTool,
    GetFileMetadataTool,
    GetRecentFilesTool,
    ListDirectoryTool,
    SearchFilesTool,
)
from openjarvis.pc_intelligence.tools.monitoring import (
    GetBatteryStatusTool,
    GetCpuUsageTool,
    GetDiskUsageTool,
    GetMemoryUsageTool,
    GetNetworkStatusTool,
    GetRunningProcessesTool,
    GetSystemHealthTool,
    GetSystemInfoTool,
)
from openjarvis.pc_intelligence.tools.project import (
    AnalyzeDependenciesTool,
    DetectProjectsTool,
    ExplainProjectArchitectureTool,
    GenerateProjectSummaryTool,
    IdentifyEntryPointsTool,
    InspectGitRepositoryTool,
    InspectProjectTool,
)
from openjarvis.pc_intelligence.tools.semantic import (
    GetIndexStatsTool,
    IndexDirectoryTool,
    RebuildIndexTool,
    SemanticSearchTool,
)

__all__ = [
    # Filesystem tools
    "FindFileTool",
    "FindFolderTool",
    "SearchFilesTool",
    "ListDirectoryTool",
    "GetFileMetadataTool",
    "GetRecentFilesTool",
    "FindLargeFilesTool",
    "FindDuplicateFilesTool",
    "GetDirectoryTreeTool",
    # Project tools
    "DetectProjectsTool",
    "InspectProjectTool",
    "AnalyzeDependenciesTool",
    "IdentifyEntryPointsTool",
    "InspectGitRepositoryTool",
    "GenerateProjectSummaryTool",
    "ExplainProjectArchitectureTool",
    # Document tools
    "ReadDocumentTool",
    "SearchDocumentsTool",
    "SummarizeDocumentTool",
    "AnalyzeLogFileTool",
    # Semantic search tools
    "SemanticSearchTool",
    "IndexDirectoryTool",
    "GetIndexStatsTool",
    "RebuildIndexTool",
    # Monitoring tools
    "GetSystemInfoTool",
    "GetCpuUsageTool",
    "GetMemoryUsageTool",
    "GetDiskUsageTool",
    "GetRunningProcessesTool",
    "GetNetworkStatusTool",
    "GetBatteryStatusTool",
    "GetSystemHealthTool",
    "OpenAppTool",
    "OpenPathTool",
    "OpenWebsiteTool",
]
