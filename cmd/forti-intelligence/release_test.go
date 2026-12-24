package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type workflowStep struct {
	If, Uses, Run string
	With          map[string]string
}

type workflowJob struct {
	If      string
	Needs   any
	With    map[string]string
	Steps   []workflowStep
	Outputs map[string]string
	Secrets map[string]string
}

type workflow struct {
	On map[string]struct {
		Inputs map[string]struct{ Default any }
	}
	Jobs map[string]workflowJob
}

func readWorkflow(t *testing.T, name string) workflow {
	t.Helper()
	var w workflow
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

// A second checkout of a mutable tag could publish an untested commit.
func TestReleaseUsesVerifiedCommit(t *testing.T) {
	checkout := func(j workflowJob) string {
		t.Helper()
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") {
				return s.With["ref"]
			}
		}
		t.Fatal("missing checkout")
		return ""
	}
	release := readWorkflow(t, "publish")
	jobs := release.Jobs
	const verified = "${{ needs.resolve.outputs.sha }}"
	if jobs["resolve"].If != "github.event_name != 'push' || !github.event.deleted" {
		t.Error("deleting a release tag must skip resolution, verification and publication")
	}
	ref := checkout(jobs["resolve"])
	if !strings.Contains(ref, "github.sha") || !strings.Contains(ref, "refs/tags/") || jobs["resolve"].Outputs["sha"] != "${{ steps.release.outputs.sha }}" {
		t.Error("pushes must use the event commit and manual releases must resolve the requested tag once")
	}
	if jobs["verify"].Needs != "resolve" || jobs["verify"].With["ref"] != verified || checkout(jobs["publish"]) != verified {
		t.Error("verification and publication must use the same pinned revision")
	}
	needs, _ := jobs["publish"].Needs.([]any)
	if !slices.Contains(needs, any("resolve")) || !slices.Contains(needs, any("verify")) {
		t.Error("publication must wait for verification")
	}
	if release.On["workflow_dispatch"].Inputs["publish_image"].Default != false || jobs["publish"].If != "github.event_name == 'push' || inputs.publish_image" {
		t.Error("manual dispatch must default to verification only")
	}
	ci := readWorkflow(t, "ci")
	for _, name := range []string{"test", "image"} {
		if checkout(ci.Jobs[name]) != "${{ inputs.ref }}" {
			t.Errorf("%s checkout lost the pinned revision", name)
		}
	}
}

// Pull requests build Distroless, so also check the release base before merge.
func TestDockerfileDefaultsToPinnedDHI(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := regexp.MustCompile(`(?m)^FROM dhi\.io/static:[^@\s]+@sha256:[0-9a-f]{64} AS hardened$`)
	if !pinned.Match(b) || !strings.Contains(string(b), "ARG RUNTIME=hardened") {
		t.Error("default builds must use a pinned Docker Hardened Image for static binaries")
	}
}

// Registry logins are scoped to a runner. Logging in on the verification
// runner alone cannot authorize Buildx on the publishing runner.
func TestReleaseUsesHardenedRuntime(t *testing.T) {
	jobs := readWorkflow(t, "publish").Jobs
	ci := readWorkflow(t, "ci")
	if ci.On["workflow_call"].Inputs["hardened"].Default != false ||
		jobs["resolve"].Outputs["hardened"] != "${{ steps.release.outputs.hardened }}" ||
		jobs["verify"].With["hardened"] != "${{ needs.resolve.outputs.hardened == 'true' }}" {
		t.Error("release verification must select the resolved runtime and ordinary CI must default to no login")
	}
	for _, name := range []string{"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"} {
		if jobs["verify"].Secrets[name] != "${{ secrets."+name+" }}" {
			t.Errorf("missing release verification secret %s", name)
		}
	}
	for name, job := range map[string]workflowJob{"verify": ci.Jobs["image"], "publish": jobs["publish"]} {
		var dhi, hub, built bool
		for _, step := range job.Steps {
			switch {
			case strings.HasPrefix(step.Uses, "docker/login-action@"):
				if step.With["registry"] == "dhi.io" {
					dhi = true
					if name == "verify" && step.If != "env.RUNTIME == 'hardened'" {
						t.Error("public CI must skip registry login")
					}
				} else if step.With["registry"] == "" {
					hub = true
				}
			case strings.Contains(step.Run, "docker build "):
				built = dhi && !hub && strings.Contains(step.Run, "RUNTIME=$RUNTIME")
			case strings.HasPrefix(step.Uses, "docker/build-push-action@"):
				built = dhi && hub && slices.Contains(strings.Fields(step.With["build-args"]), "RUNTIME=hardened") &&
					step.With["platforms"] == "linux/amd64,linux/arm64"
			}
		}
		if !built {
			t.Errorf("%s must select the expected runtime and log in to the required registries before building", name)
		}
	}
}
