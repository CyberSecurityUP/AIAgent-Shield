// Package intercept defines the interception context and types used throughout the pipeline.
// This is a leaf package with zero internal dependencies.
package intercept

import (
	"time"
)

// InterceptType identifies what kind of interception point is being evaluated.
type InterceptType int

const (
	UserInput     InterceptType = iota // User prompt before it reaches the agent
	LLMRequest                         // Outbound request to an LLM API
	LLMResponse                        // Inbound response from an LLM API
	ToolCallHTTP                       // Agent calling an external HTTP API
	ToolCallShell                      // Agent executing a shell command
	ToolCallFile                       // Agent reading/writing a file
	ToolCallDB                         // Agent querying a database
	RAGQuery                           // Query sent to a vector store / retrieval system
	RAGResult                          // Documents returned from RAG
)

func (t InterceptType) String() string {
	switch t {
	case UserInput:
		return "USER_INPUT"
	case LLMRequest:
		return "LLM_REQUEST"
	case LLMResponse:
		return "LLM_RESPONSE"
	case ToolCallHTTP:
		return "TOOL_CALL_HTTP"
	case ToolCallShell:
		return "TOOL_CALL_SHELL"
	case ToolCallFile:
		return "TOOL_CALL_FILE"
	case ToolCallDB:
		return "TOOL_CALL_DB"
	case RAGQuery:
		return "RAG_QUERY"
	case RAGResult:
		return "RAG_RESULT"
	default:
		return "UNKNOWN"
	}
}

// IsToolCall returns true if this intercept type is any kind of tool call.
func (t InterceptType) IsToolCall() bool {
	return t == ToolCallHTTP || t == ToolCallShell || t == ToolCallFile || t == ToolCallDB
}

// Context carries all data needed for policy evaluation.
// A new Context is created for each interception point.
type Context struct {
	// Identity and tracing.
	RequestID string
	TraceID   string
	TenantID  string
	AgentID   string
	SessionID string
	Timestamp time.Time

	// What kind of interception this is.
	Type InterceptType

	// The content being inspected.
	Content Content

	// Metadata: arbitrary key-value pairs (headers, tool name, model, etc.).
	Metadata map[string]interface{}
}

// NewContext creates a new interception context with the given type.
func NewContext(itype InterceptType) *Context {
	return &Context{
		Type:      itype,
		Timestamp: time.Now(),
		Metadata:  make(map[string]interface{}),
	}
}

// GetMeta returns a metadata value by key, or nil if not found.
func (c *Context) GetMeta(key string) interface{} {
	if c.Metadata == nil {
		return nil
	}
	return c.Metadata[key]
}

// GetMetaString returns a metadata value as a string, or empty if not found or not a string.
func (c *Context) GetMetaString(key string) string {
	v := c.GetMeta(key)
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// SetMeta sets a metadata key-value pair.
func (c *Context) SetMeta(key string, value interface{}) {
	if c.Metadata == nil {
		c.Metadata = make(map[string]interface{})
	}
	c.Metadata[key] = value
}

// Content represents the payload being inspected.
type Content struct {
	// The raw text. For most interceptions, this is the primary content.
	Text string

	// Structured data (e.g., JSON body of a tool call).
	Data map[string]interface{}

	// For file operations: path and operation.
	FilePath      string
	FileOperation string // "read", "write", "delete"

	// For DB operations: query string and DB type.
	Query  string
	DBType string // "postgres", "mysql", "mongodb"

	// For HTTP tool calls.
	HTTPMethod  string
	HTTPURL     string
	HTTPHeaders map[string]string
	HTTPBody    []byte

	// For shell tool calls.
	Command string
	Args    []string
}

// MatchEvidence records what matched during evaluation.
type MatchEvidence struct {
	PlaybookID string
	MatchType  string // "regex", "contains", "prefix", "suffix", "metadata", "semantic"
	Snippet    string // redacted/truncated snippet of what matched
	Location   string // where in the content the match was found
}
