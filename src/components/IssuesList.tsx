
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { AlertTriangle, Info, CheckCircle, Bug, Shield, ExternalLink, Hash, Target, FileText, Percent } from "lucide-react";
import { SecurityIssue } from "@/types/sanitization";

interface IssuesListProps {
  issues: SecurityIssue[];
  expertMode: boolean;
}

export const IssuesList = ({ issues, expertMode }: IssuesListProps) => {
  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case 'critical':
        return <AlertTriangle className="h-4 w-4 text-red-500 animate-pulse" />;
      case 'high':
        return <AlertTriangle className="h-4 w-4 text-red-400" />;
      case 'moderate':
        return <Info className="h-4 w-4 text-yellow-400" />;
      case 'low':
        return <Bug className="h-4 w-4 text-blue-400" />;
      default:
        return <CheckCircle className="h-4 w-4 text-terminal-green" />;
    }
  };

  const getSeverityBadge = (severity: string) => {
    const colors: Record<string, string> = {
      critical: 'bg-red-950 text-red-200 border-red-500',
      high: 'bg-red-900/80 text-red-200 border-red-500/50',
      moderate: 'bg-yellow-900/80 text-yellow-200 border-yellow-500/50',
      low: 'bg-blue-900/80 text-blue-200 border-blue-500/50'
    };

    return (
      <Badge variant="outline" className={`${colors[severity] || ''} text-xs font-mono tracking-wider`}>
        [{severity.toUpperCase()}]
      </Badge>
    );
  };

  const getConfidenceColor = (confidence: number) => {
    if (confidence >= 80) return 'text-red-400';
    if (confidence >= 60) return 'text-yellow-400';
    return 'text-blue-400';
  };

  if (issues.length === 0) {
    return (
      <Card className="border-terminal-green/30 bg-card">
        <CardHeader className="pb-3 border-b border-terminal-green/20">
          <CardTitle className="text-sm font-mono text-terminal-green flex items-center gap-2">
            <Bug className="h-4 w-4" />
            THREAT_ANALYSIS_LOG
            <Badge variant="outline" className="bg-terminal-green/20 text-terminal-green border-terminal-green/50 font-mono text-xs">
              0
            </Badge>
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="text-center py-4 text-muted-foreground font-mono text-xs">
            <CheckCircle className="h-8 w-8 mx-auto mb-2 text-terminal-green" />
            // NO_THREATS_DETECTED
            <br />
            // All security protocols passed
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="border-terminal-green/30 bg-card">
      <CardHeader className="pb-3 border-b border-terminal-green/20">
        <CardTitle className="text-sm font-mono text-terminal-green flex items-center gap-2">
          <Bug className="h-4 w-4" />
          THREAT_ANALYSIS_LOG
          <Badge variant="outline" className="bg-terminal-green/20 text-terminal-green border-terminal-green/50 font-mono text-xs">
            {issues.length}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="pt-4">
        <div className="space-y-4">
          {issues.map((issue, index) => (
            <div
              key={issue.id || index}
              className={`p-4 rounded border bg-terminal-bg space-y-3 ${
                issue.severity === 'critical'
                  ? 'border-red-500/50 bg-red-950/10'
                  : 'border-terminal-green/20'
              }`}
            >
              {/* Header Row - Always visible */}
              <div className="flex items-start gap-3">
                {getSeverityIcon(issue.severity)}
                <div className="flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 mb-2">
                    {getSeverityBadge(issue.severity)}
                    <span className="font-mono text-xs text-terminal-green font-bold">
                      {issue.type.replace(/_/g, '_').toUpperCase()}
                    </span>
                    {issue.confidence && (
                      <span className={`font-mono text-xs ${getConfidenceColor(issue.confidence)}`}>
                        {issue.confidence}% confidence
                      </span>
                    )}
                  </div>
                  <p className="text-xs font-mono text-muted-foreground leading-relaxed">
                    // {issue.description}
                  </p>
                </div>
              </div>

              {/* Audit ID - Always visible */}
              {issue.id && (
                <div className="flex items-center gap-2 pl-7">
                  <Hash className="h-3 w-3 text-terminal-green/60" />
                  <span className="font-mono text-xs text-terminal-green/60">
                    {issue.id}
                  </span>
                  {issue.location && (
                    <>
                      <span className="text-terminal-green/30">|</span>
                      <span className="font-mono text-xs text-terminal-green/60">
                        {issue.location}
                      </span>
                    </>
                  )}
                </div>
              )}

              {/* Technical Details - Always visible when available */}
              {issue.technicalDetails && (
                <div className="pl-7">
                  <div className="bg-terminal-bg/50 rounded border border-terminal-green/10 p-3">
                    <div className="flex items-center gap-2 mb-2">
                      <FileText className="h-3 w-3 text-terminal-green" />
                      <span className="font-mono text-xs text-terminal-green font-bold">TECHNICAL_DETAILS</span>
                    </div>
                    <pre className="text-xs font-mono text-muted-foreground leading-relaxed whitespace-pre-wrap break-words">
                      {issue.technicalDetails}
                    </pre>
                  </div>
                </div>
              )}

              {/* Recommendation - Always visible when available */}
              {issue.recommendation && (
                <div className="pl-7">
                  <div className="bg-terminal-green/10 rounded border border-terminal-green/20 p-3">
                    <div className="flex items-center gap-2 mb-1">
                      <CheckCircle className="h-3 w-3 text-terminal-green" />
                      <span className="font-mono text-xs text-terminal-green font-bold">RECOMMENDATION</span>
                    </div>
                    <p className="text-xs font-mono text-terminal-green/80">
                      {issue.recommendation}
                    </p>
                  </div>
                </div>
              )}

              {/* Expert Mode - Additional Details */}
              {expertMode && (
                <div className="space-y-3 pl-7">
                  {/* Pattern Details */}
                  {issue.pattern && (
                    <div className="bg-red-950/20 rounded border border-red-500/20 p-3">
                      <div className="flex items-center gap-2 mb-2">
                        <Target className="h-3 w-3 text-red-400" />
                        <span className="font-mono text-xs text-red-400 font-bold">DETECTION_PATTERN</span>
                      </div>
                      <pre className="text-xs font-mono text-red-200 whitespace-pre-wrap break-all bg-red-950/30 p-2 rounded">
                        {issue.pattern.length > 150 ?
                          `${issue.pattern.substring(0, 150)}...` :
                          issue.pattern
                        }
                      </pre>
                    </div>
                  )}

                  {/* Confidence & Bypass Info */}
                  <div className="flex flex-wrap gap-3 text-xs font-mono">
                    {issue.confidence && (
                      <div className="flex items-center gap-1">
                        <Percent className="h-3 w-3 text-terminal-green/60" />
                        <span className="text-muted-foreground">Confidence:</span>
                        <span className={getConfidenceColor(issue.confidence)}>{issue.confidence}%</span>
                      </div>
                    )}
                    {issue.bypassAttempt && (
                      <div className="flex items-center gap-1">
                        <Shield className="h-3 w-3 text-red-400" />
                        <span className="text-red-400">BYPASS_ATTEMPT</span>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Summary Footer */}
        <div className="mt-4 pt-4 border-t border-terminal-green/20">
          <div className="flex flex-wrap gap-4 text-xs font-mono text-muted-foreground">
            <span>
              CRITICAL: <span className="text-red-400">{issues.filter(i => i.severity === 'critical').length}</span>
            </span>
            <span>
              HIGH: <span className="text-red-300">{issues.filter(i => i.severity === 'high').length}</span>
            </span>
            <span>
              MODERATE: <span className="text-yellow-400">{issues.filter(i => i.severity === 'moderate').length}</span>
            </span>
            <span>
              LOW: <span className="text-blue-400">{issues.filter(i => i.severity === 'low').length}</span>
            </span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
};
