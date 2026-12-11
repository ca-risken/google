package asset

import (
	"errors"
	"slices"
	"testing"

	"cloud.google.com/go/asset/apiv1/assetpb"
	bucketIAM "cloud.google.com/go/iam"
	iam "cloud.google.com/go/iam/apiv1/iampb"
	"github.com/ca-risken/common/pkg/logging"
	"github.com/ca-risken/core/proto/finding"
	"github.com/ca-risken/core/proto/finding/mocks"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/mock"
	empty "google.golang.org/protobuf/types/known/emptypb"
)

func TestPutFindingsWithDLPTags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		input  *bool
		public bool
		want   []string
	}{
		{name: "real sensitive data", input: new(false), public: true, want: []string{"public-facing", "pii", "sensitive-data"}},
		{name: "test data", input: new(true), public: true, want: []string{"public-facing"}},
		{name: "unknown test data status", public: true, want: []string{"public-facing"}},
		{name: "no longer public", input: new(false)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			member := "user:owner@example.test"
			wantScore := float32(0.1)
			if tt.public {
				member = allUsers
				wantScore = 0.7
			}
			input := &assetFinding{
				Asset: &assetpb.ResourceSearchResult{AssetType: assetTypeBucket, Name: "//storage.googleapis.com/test-bucket", DisplayName: "test-bucket"},
				BucketPolicy: &bucketIAM.Policy{InternalProto: &iam.Policy{Bindings: []*iam.Binding{
					{Role: "roles/storage.objectViewer", Members: []string{member}},
				}}},
				DlpScan: &bucketDLPScan{SensitiveObjects: []bucketFileScan{
					{Object: "customers.csv", TestData: tt.input, ContentType: []string{"PII"}},
				}},
			}
			client := mocks.NewFindingServiceClient(t)
			client.On("PutFindingBatch", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
				stored := args.Get(1).(*finding.PutFindingBatchRequest).Finding[0]
				tags := tagNames(stored.Tag)
				want := append([]string{"google", "gcp", "asset", "test-project", "storage"}, tt.want...)
				slices.Sort(tags)
				slices.Sort(want)
				if diff := cmp.Diff(want, tags); diff != "" {
					t.Errorf("registered tags mismatch (-want +got):\n%s", diff)
				}
				if stored.Finding.OriginalScore != wantScore {
					t.Errorf("score = %v, want %v", stored.Finding.OriginalScore, wantScore)
				}
			}).Return(&empty.Empty{}, nil).Once()
			client.On("BatchListFinding", mock.Anything, mock.Anything).Return(&finding.BatchListFindingResponse{}, nil).Once()
			handler := &SqsHandler{findingClient: client, logger: logging.NewLogger()}
			if err := handler.putFindings(t.Context(), 1, "test-project", []*assetFinding{input}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBucketDLPFindingTags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input *bucketDLPScan
		want  []string
	}{
		{name: "not scanned"},
		{name: "no sensitive files", input: &bucketDLPScan{}},
		{
			name: "test data",
			input: &bucketDLPScan{SensitiveObjects: []bucketFileScan{
				{TestData: new(true), ContentType: []string{"PII"}},
			}},
		},
		{
			name: "unknown test data status",
			input: &bucketDLPScan{SensitiveObjects: []bucketFileScan{
				{ContentType: []string{"PII"}},
			}},
		},
		{
			name: "all real data categories are deduplicated",
			input: &bucketDLPScan{SensitiveObjects: []bucketFileScan{
				{TestData: new(false), ContentType: []string{"PII", "CREDENTIAL", "PAYMENT_CARD", "CLIENT_DATA", "OTHER"}},
				{TestData: new(false), ContentType: []string{"PII"}},
			}},
			want: []string{"client-data", "credential", "payment-card", "pii", "sensitive-data", "sensitive-other"},
		},
		{
			name: "categories only from real sensitive files",
			input: &bucketDLPScan{ContentType: []string{"CREDENTIAL", "PAYMENT_CARD", "PII"}, SensitiveObjects: []bucketFileScan{
				{TestData: new(false), ContentType: []string{"CREDENTIAL"}},
				{TestData: new(true), ContentType: []string{"PII"}},
				{ContentType: []string{"PAYMENT_CARD"}},
			}},
			want: []string{"credential", "sensitive-data"},
		},
		{
			name: "real data without a known category",
			input: &bucketDLPScan{SensitiveObjects: []bucketFileScan{
				{TestData: new(false), ContentType: []string{"UNSPECIFIED", "NEW_CATEGORY"}},
			}},
			want: []string{"sensitive-data"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.input.findingTags(); cmp.Diff(tt.want, got) != "" {
				t.Errorf("finding tags mismatch (-want +got):\n%s", cmp.Diff(tt.want, got))
			}
		})
	}
}

func TestRemoveStaleDLPFindingTags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name             string
		input            []string
		otherFindingTags []string
		want             []uint64
		wantResource     []uint64
	}{
		{name: "category changed", input: []string{"public-facing", "credential", "sensitive-data"}, want: []uint64{11}, wantResource: []uint64{101}},
		{name: "no real sensitive data", input: []string{"public-facing"}, want: []uint64{11, 12, 13}, wantResource: []uint64{101, 102, 103}},
		{name: "bucket became private", want: []uint64{11, 12, 13, 15}, wantResource: []uint64{101, 102, 103, 105}},
		{name: "another finding still has PII", input: []string{"public-facing", "credential", "sensitive-data"}, otherFindingTags: []string{"pii", "sensitive-data"}, want: []uint64{11}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := mocks.NewFindingServiceClient(t)
			updates := []*finding.FindingBatchForUpsert{{Finding: &finding.FindingForUpsert{DataSourceId: "current", ResourceName: "bucket"}}}
			for _, name := range tt.input {
				updates[0].Tag = append(updates[0].Tag, &finding.FindingTagForBatch{Tag: name})
			}
			if len(tt.otherFindingTags) > 0 {
				other := &finding.FindingBatchForUpsert{Finding: &finding.FindingForUpsert{DataSourceId: "other", ResourceName: "bucket"}}
				for _, name := range tt.otherFindingTags {
					other.Tag = append(other.Tag, &finding.FindingTagForBatch{Tag: name})
				}
				updates = append(updates, other)
			}
			client.On("BatchListFinding", mock.Anything, mock.MatchedBy(func(req *finding.BatchListFindingRequest) bool {
				return req.ProjectId == 1 && cmp.Diff([]string{"bucket"}, req.ResourceName) == ""
			})).Return(&finding.BatchListFindingResponse{FindingId: []uint64{2, 1, 2, 1, 1}}, nil).Once()
			client.On("GetFinding", mock.Anything, &finding.GetFindingRequest{ProjectId: 1, FindingId: 1}).Return(&finding.GetFindingResponse{Finding: &finding.Finding{DataSourceId: "current", ResourceName: "bucket"}}, nil).Once()
			// The search API can return partial resource-name matches; leave these untouched.
			client.On("GetFinding", mock.Anything, &finding.GetFindingRequest{ProjectId: 1, FindingId: 2}).Return(&finding.GetFindingResponse{Finding: &finding.Finding{DataSourceId: "current", ResourceName: "bucket-other"}}, nil).Once()
			client.On("ListFindingTag", mock.Anything, &finding.ListFindingTagRequest{ProjectId: 1, FindingId: 1, Limit: 200}).Return(&finding.ListFindingTagResponse{Tag: []*finding.FindingTag{
				{FindingTagId: 11, Tag: "pii"}, {FindingTagId: 12, Tag: "credential"}, {FindingTagId: 13, Tag: "sensitive-data"},
				{FindingTagId: 14, Tag: "manual-tag"}, {FindingTagId: 15, Tag: "public-facing"},
			}}, nil).Once()
			var gotResource []uint64
			if len(tt.wantResource) > 0 {
				client.On("PutResource", mock.Anything, &finding.PutResourceRequest{ProjectId: 1, Resource: &finding.ResourceForUpsert{ProjectId: 1, ResourceName: "bucket"}}).Return(&finding.PutResourceResponse{Resource: &finding.Resource{ResourceId: 10}}, nil).Once()
				client.On("ListResourceTag", mock.Anything, &finding.ListResourceTagRequest{ProjectId: 1, ResourceId: 10, Limit: 200}).Return(&finding.ListResourceTagResponse{Tag: []*finding.ResourceTag{
					{ResourceTagId: 101, Tag: "pii"}, {ResourceTagId: 102, Tag: "credential"}, {ResourceTagId: 103, Tag: "sensitive-data"},
					{ResourceTagId: 104, Tag: "manual-tag"}, {ResourceTagId: 105, Tag: "public-facing"},
				}}, nil).Once()
				client.On("UntagResource", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
					gotResource = append(gotResource, args.Get(1).(*finding.UntagResourceRequest).ResourceTagId)
				}).Return(&empty.Empty{}, nil).Times(len(tt.wantResource))
			}
			var got []uint64
			client.On("UntagFinding", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
				got = append(got, args.Get(1).(*finding.UntagFindingRequest).FindingTagId)
			}).Return(&empty.Empty{}, nil).Times(len(tt.want))
			handler := &SqsHandler{findingClient: client}
			if err := handler.removeStaleDLPFindingTags(t.Context(), 1, updates); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("removed finding tags mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantResource, gotResource); diff != "" {
				t.Errorf("removed resource tags mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRemoveStaleDLPTagsRetainsFindingTagsOnResourceError(t *testing.T) {
	client := mocks.NewFindingServiceClient(t)
	want := errors.New("resource update failed")
	client.On("BatchListFinding", mock.Anything, mock.Anything).Return(&finding.BatchListFindingResponse{FindingId: []uint64{1}}, nil).Once()
	client.On("GetFinding", mock.Anything, mock.Anything).Return(&finding.GetFindingResponse{Finding: &finding.Finding{DataSourceId: "current", ResourceName: "bucket"}}, nil).Once()
	client.On("ListFindingTag", mock.Anything, mock.Anything).Return(&finding.ListFindingTagResponse{Tag: []*finding.FindingTag{{FindingTagId: 1, Tag: "pii"}}}, nil).Once()
	client.On("PutResource", mock.Anything, mock.Anything).Return((*finding.PutResourceResponse)(nil), want).Once()
	handler := &SqsHandler{findingClient: client}
	input := []*finding.FindingBatchForUpsert{{Finding: &finding.FindingForUpsert{DataSourceId: "current", ResourceName: "bucket"}}}
	if got := handler.removeStaleDLPFindingTags(t.Context(), 1, input); !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}
