"""PC Intelligence tools package."""

from openjarvis.pc_intelligence.tools.filesystem import (
    FindFileTool,
    FindFolderTool,
    SearchFilesTool,
    ListDirectoryTool,
    GetFileMetadataTool,
    GetRecentFilesTool,
    FindLargeFilesTool,
    FindDuplicateFilesTool,
    GetDirectoryTreeTool,
)

from openjarvis.pc_intelligence.tools.project import (
    DetectProjectsTool,
    InspectProjectTool,
    AnalyzeDependenciesTool,
    IdentifyEntryPointsTool,
    InspectGitRepositoryTool,
    GenerateProjectSummaryTool,
    ExplainProjectArchitectureTool,
)

from openjarvis.pc_intelligence.tools.document import (
    ReadDocumentTool,
    SearchDocumentsTool,
    SummarizeDocumentTool,
    AnalyzeLogFileTool,
)

from openjarvis.pc_intelligence.tools.semantic import (
    SemanticSearchTool,
    IndexDirectoryTool,
    GetIndexStatsTool,
    RebuildIndexTool,
)

from openjarvis.pc_intelligence.tools.monitoring import (
    GetSystemInfoTool,
    GetCpuUsageTool,
    GetMemoryUsageTool,
    GetDiskUsageTool,
    GetRunningProcessesTool,
    GetNetworkStatusTool,
    GetBatteryStatusTool,
    GetSystemHealthTool,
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
]