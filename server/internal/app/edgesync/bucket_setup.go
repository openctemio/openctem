package edgesync

// The texts a person needs to set up the drop-off point in a bucket: the
// bucket policy, the cleanup rule, the prefix, both settings files and, for
// AWS, a script that creates it all in the person's own cloud shell.
//
// No key is asked for, received or logged: the request has no field for one,
// the script prints the two key pairs in the person's own shell, and each
// host asks for its pair on the terminal. The policy and the cleanup rule are
// the ones of the sensor guide (docs/EDGE.md of the sensor repository).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
)

const (
	// bucketPrefix is where a link's objects are, in the settings files the
	// platform writes. Links that share a bucket are separated below it.
	bucketPrefix = "edge"
	edgeUser     = "openctem-edge"
	relayUser    = "openctem-relay"
	// exampleAccount is the account number of the guide's example, for a
	// policy the person applies by hand.
	exampleAccount = "111122223333"
	// mailboxFallback stands in the relay entry until the link has a name.
	mailboxFallback = "<mailbox>"
)

var (
	bucketRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	awsRegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	hostPortRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$`)
)

// BucketSetupRequest names a bucket. It has no field for a key on purpose.
type BucketSetupRequest struct {
	Bucket string `json:"bucket"`
	Region string `json:"region"`
	// Endpoint is the https address of an S3-compatible server; empty means
	// AWS.
	Endpoint string `json:"endpoint,omitempty"`
	// PathStyle says whether the server names buckets in the path. It is
	// used with an endpoint only and is true unless set to false.
	PathStyle *bool `json:"path_style,omitempty"`
	// Mailbox is the mailbox name of the link, when there is one already.
	Mailbox string `json:"mailbox,omitempty"`
}

// BucketSetup is the generated text. None of it is secret.
type BucketSetup struct {
	Bucket string `json:"bucket"`
	Prefix string `json:"prefix"`
	// Policy is the bucket policy. Without an AWS create script, put your two
	// users in place of the example ones.
	Policy string `json:"policy"`
	// Lifecycle removes objects after 30 days.
	Lifecycle string `json:"lifecycle"`
	// RelayEntry goes in the relay sensor's mailbox file.
	RelayEntry string `json:"relay_entry"`
	// EdgeFile is the outside sensor's mailbox file.
	EdgeFile string `json:"edge_file"`
	// CreateScript (AWS only) runs in the person's own cloud shell.
	CreateScript string `json:"create_script,omitempty"`
}

// bucketSettings is one mailbox of a sensor's mailbox file.
type bucketSettings struct {
	Type      string `json:"type"`
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	PathStyle bool   `json:"path_style,omitempty"`
	AccessKey string `json:"access_key_file"`
	SecretKey string `json:"secret_key_file"`
}

// NewBucketSetup checks the names and writes the texts. Everything a caller
// controls is matched against a strict pattern, so nothing in the script or
// the files can break out of its quotes.
func NewBucketSetup(in BucketSetupRequest) (*BucketSetup, error) {
	invalid := func(what string) (*BucketSetup, error) {
		return nil, fmt.Errorf("%w: %s", edgelink.ErrInvalid, what)
	}
	if !bucketRe.MatchString(in.Bucket) || strings.Contains(in.Bucket, "..") {
		return invalid("bucket name")
	}
	if !regionRe.MatchString(in.Region) {
		return invalid("region")
	}
	mailbox := in.Mailbox
	if mailbox == "" {
		mailbox = mailboxFallback
	} else if !edgelink.ValidMailbox(mailbox) {
		return invalid("mailbox name")
	}
	aws := in.Endpoint == ""
	endpoint, pathStyle := in.Endpoint, false
	if aws {
		if !awsRegionRe.MatchString(in.Region) {
			return invalid("AWS region")
		}
		if otherPartition(in.Region) {
			return invalid("AWS region: this one is outside the standard AWS partition; give its endpoint instead")
		}
		if in.PathStyle != nil {
			return invalid("path_style without an endpoint")
		}
		endpoint = "https://s3." + in.Region + ".amazonaws.com"
	} else {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || !hostPortRe.MatchString(u.Host) || endpoint != "https://"+u.Host {
			return invalid("endpoint: give https://host or https://host:port")
		}
		pathStyle = in.PathStyle == nil || *in.PathStyle
	}

	entry := func(accessFile, secretFile string) bucketSettings {
		return bucketSettings{
			Type: "s3", Endpoint: endpoint, Region: in.Region, Bucket: in.Bucket, Prefix: bucketPrefix,
			PathStyle: pathStyle, AccessKey: accessFile, SecretKey: secretFile,
		}
	}
	relay, err := json.Marshal(entry(relaySettings+"/"+mailbox+"_access_key", relaySettings+"/"+mailbox+"_secret_key")) //nolint:gosec // G117: paths of key files, not keys
	if err != nil {
		return nil, err
	}
	edge, err := json.Marshal(map[string]map[string]bucketSettings{ //nolint:gosec // G117: paths of key files, not keys
		"mailboxes": {"edge": entry(edgeSettings+"/access_key", edgeSettings+"/secret_key")}, //nolint:gosec // G117: paths of key files, not keys
	})
	if err != nil {
		return nil, err
	}
	out := &BucketSetup{
		Bucket: in.Bucket, Prefix: bucketPrefix,
		Policy:     bucketPolicy(in.Bucket, bucketPrefix, exampleAccount),
		Lifecycle:  bucketLifecycle(bucketPrefix),
		RelayEntry: `"` + mailbox + `": ` + unescapeAngles(relay),
		EdgeFile:   string(edge),
	}
	if aws {
		out.CreateScript = awsCreateScript(in.Bucket, in.Region)
	}
	return out, nil
}

// otherPartition says whether a region's ARNs and addresses differ from the
// standard ones the texts are written with.
func otherPartition(region string) bool {
	return strings.HasPrefix(region, "cn-") || strings.HasPrefix(region, "us-gov-") || strings.Contains(region, "-iso")
}

// unescapeAngles keeps the placeholder of an unnamed mailbox readable.
func unescapeAngles(b []byte) string {
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(b))
}

// bucketPolicy gives each side only what it needs; no side may delete.
func bucketPolicy(bucket, prefix, account string) string {
	arn := "arn:aws:s3:::" + bucket
	obj := func(kinds ...string) string {
		out := make([]string, len(kinds))
		for i, k := range kinds {
			out[i] = `"` + arn + "/" + prefix + "/" + k + `"`
		}
		return "[" + strings.Join(out, ", ") + "]"
	}
	statement := func(sid, user, action, resource string) string {
		return `    {"Sid": "` + sid + `", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::` + account + `:user/` + user + `"},` + "\n" +
			`     "Action": "` + action + `", "Resource": ` + resource
	}
	return "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n" +
		strings.Join([]string{
			statement("EdgeWritesItsOwnObjects", edgeUser, "s3:PutObject", obj("l/*/r/*", "l/*/h/*", "l/*/i/*")) + "}",
			statement("EdgeReadsScopeOffersAndItsPages", edgeUser, "s3:GetObject", obj("l/*/s/*", "p/*", "l/*/r/*")) + "}",
			statement("RelayReadsEdgeObjects", relayUser, "s3:GetObject", obj("l/*/r/*", "l/*/h/*", "l/*/i/*")) + "}",
			statement("RelayWritesScopeAndOffers", relayUser, "s3:PutObject", obj("l/*/s/*", "p/*")) + "}",
			statement("RelayListsThePrefix", relayUser, "s3:ListBucket", `"`+arn+`"`) +
				",\n     \"Condition\": {\"StringLike\": {\"s3:prefix\": [\"" + prefix + "/*\"]}}}",
		}, ",\n") +
		"\n  ]\n}"
}

func bucketLifecycle(prefix string) string {
	return `{"Rules": [{"ID": "openctem-edge-30d", "Status": "Enabled", "Filter": {"Prefix": "` + prefix + `/"}, "Expiration": {"Days": 30}}]}`
}

// awsCreateScript creates the bucket, the two users, the policy and the
// cleanup rule with the person's own rights, and prints the two key pairs in
// their shell. It stops before making anything when the bucket or a user
// already exists.
func awsCreateScript(bucket, region string) string {
	location := ""
	if region != "us-east-1" {
		location = ` --create-bucket-configuration LocationConstraint="$REGION"`
	}
	return `sh <<'OPENCTEM_SETUP'
set -eu
export AWS_PAGER=
BUCKET='` + bucket + `'
REGION='` + region + `'
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
# An existing bucket is never touched: its rules would be overwritten.
if answer=$(aws s3api head-bucket --bucket "$BUCKET" --region "$REGION" 2>&1); then
  echo "The bucket $BUCKET already exists. Nothing was made. Give a new name." >&2
  exit 1
fi
case $answer in
  *'(404)'*) ;;
  *)
    echo "Could not check that the bucket $BUCKET is new (it may belong to someone else). Nothing was made." >&2
    printf '%s\n' "$answer" >&2
    exit 1
    ;;
esac
for u in ` + edgeUser + ` ` + relayUser + `; do
  if aws iam get-user --user-name "$u" >/dev/null 2>&1; then
    echo "The user $u already exists. Nothing was made. Use the policy and make the keys by hand." >&2
    exit 1
  fi
done
aws s3api create-bucket --bucket "$BUCKET" --region "$REGION"` + location + ` >/dev/null
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws iam create-user --user-name ` + edgeUser + ` >/dev/null
aws iam create-user --user-name ` + relayUser + ` >/dev/null
policy=$(cat <<OPENCTEM_POLICY
` + bucketPolicy(bucket, bucketPrefix, "$ACCOUNT") + `
OPENCTEM_POLICY
)
tries=0
until aws s3api put-bucket-policy --bucket "$BUCKET" --policy "$policy"; do
  tries=$((tries + 1))
  [ "$tries" -lt 12 ] || exit 1
  echo 'Waiting until the new users can be named in a policy...' >&2
  sleep 5
done
aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration '` + bucketLifecycle(bucketPrefix) + `'
echo 'Two key pairs follow, shown once. Type each on its own host when asked.'
for u in ` + edgeUser + ` ` + relayUser + `; do
  echo "== $u"
  aws iam create-access-key --user-name "$u" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text
done
OPENCTEM_SETUP`
}
