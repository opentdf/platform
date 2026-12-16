// Use the shared LoadKeycloakData from the CLI package

package cukes

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"text/template"
	"time"

	"github.com/cucumber/godog"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/opentdf/platform/lib/fixtures"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/cmd"
	"github.com/opentdf/platform/service/pkg/server"
	tc "github.com/testcontainers/testcontainers-go/modules/compose"
	"gopkg.in/yaml.v2"
)

const (
	containerKeyPath                   = "/app/keys"
	defaultContainerPlatformPort       = 8080
	debugVersion                       = "DEBUG"
	platformImageEnvironment           = "PLATFORM_IMAGE"
	platformImageEnvironmentLocalImage = "platform-cukes:latest"
	clientID                           = "opentdf"
	platformClientSecret               = "secret"
	userContextKey                     = "platform_users"
)

//go:embed resources/platform.template
var platformTemplate string

//go:embed resources/platform_compose.template
var platformComposeTemplate string

//go:embed resources/keycloak_base.template
var keycloakBaseTemplate string

type LocalPlatformStepDefinitions struct {
	PlatformCukesContext *PlatformTestSuiteContext
}

type platformStartOptions struct {
	platformProvisionPath  *string
	kcProvisionPath        *template.Template
	provisionDefaultPolicy bool
	ersConfig              *ERSInlineConfig
	httpWriteTimeout       time.Duration
	// authIssuers are additional trusted token issuers injected under server.auth.issuers.
	authIssuers []map[string]any
}

func (s *LocalPlatformStepDefinitions) aUser(ctx context.Context, username string, email string, attributes *godog.Table) (context.Context, error) {
	attributeMap := map[string]any{}
	cellMap := map[string]int{}
	for ri, row := range attributes.Rows {
		if ri == 0 {
			for ci, c := range row.Cells {
				cellMap[c.Value] = ci
			}
		} else {
			key := row.Cells[cellMap["name"]].Value
			value := row.Cells[cellMap["value"]].Value
			var attributeAny interface{}
			jsonErr := json.Unmarshal([]byte(value), &attributeAny)
			if jsonErr != nil {
				attributeMap[key] = value
			} else {
				attributeMap[key] = attributeAny
			}
		}
	}
	return registerLocalUser(ctx, username, email, attributeMap)
}

func registerLocalUser(ctx context.Context, username, email string, attributeMap map[string]any) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	var users []map[string]any
	userObj := scenarioContext.GetObject(userContextKey)
	if userObj != nil {
		usersObj, ok := scenarioContext.GetObject(userContextKey).([]map[string]any)
		if !ok {
			return ctx, errors.New("invalid user object")
		}
		users = usersObj
	} else {
		users = []map[string]any{}
	}
	user := map[string]any{
		"username":  username,
		"enabled":   true,
		"firstName": "fn",
		"lastName":  "ln",
		"email":     email,
		"credentials": []map[string]any{
			{
				"value": "testuser123",
				"type":  "password",
			},
		},
		"attributes": attributeMap,
		"realmRoles": []string{"opentdf-standard"},
	}
	users = append(users, user)
	scenarioContext.RecordObject(userContextKey, users)
	return ctx, nil
}

// reattachSharedPlatform prepares a scenario that reuses a platform an earlier
// @stateless scenario already stood up. Each godog scenario gets its own
// PlatformScenarioContext with a nil SDK, so the SDK has to be re-attached to the
// shared endpoint before step definitions (and the Background) can use it.
func reattachSharedPlatform(ctx context.Context, scenarioContext *PlatformScenarioContext, options *platformStartOptions) error {
	if scenarioContext.SDK == nil {
		//nolint:contextcheck // otdf.New takes no context parameter
		platformSDK, err := otdf.New(
			scenarioContext.ScenarioOptions.PlatformEndpoint,
			otdf.WithInsecureSkipVerifyConn(),
			otdf.WithClientCredentials(clientID, platformClientSecret, nil),
		)
		if err != nil {
			return err
		}
		scenarioContext.SDK = platformSDK
	}
	dbName := scenarioContext.ScenarioOptions.DatabaseName
	if options.provisionDefaultPolicy && !scenarioContext.TestSuiteContext.defaultPolicyDBs[dbName] {
		if err := provisionDefaultPolicy(ctx, scenarioContext.SDK); err != nil {
			return fmt.Errorf("provision default policy: %w", err)
		}
		scenarioContext.TestSuiteContext.defaultPolicyDBs[dbName] = true
	}
	return nil
}

func ensurePlatformPort(ctx context.Context, scenarioOptions *LocalDevScenarioOptions) {
	if scenarioOptions.PlatformPort == 0 {
		scenarioOptions.PlatformPort = openPort(ctx)
	}
	if scenarioOptions.PlatformEndpoint == "" {
		scenarioOptions.PlatformEndpoint = "http://" + net.JoinHostPort("localhost", strconv.Itoa(scenarioOptions.PlatformPort))
	}
}

func (s *LocalPlatformStepDefinitions) commonLocalPlatform(ctx context.Context, options *platformStartOptions) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	logger := scenarioContext.TestSuiteContext.Logger
	if scenarioContext.Stateless && scenarioContext.ScenarioOptions.PlatformReady {
		// Platform is already up (shared across @stateless scenarios).
		return ctx, reattachSharedPlatform(ctx, scenarioContext, options)
	}
	localPlatformGlue, ok := (*scenarioContext.TestSuiteContext.PlatformGlue).(*LocalDevPlatformGlue)
	if !ok {
		return ctx, errors.New("failed to load local platform glue")
	}
	localPlatformOptions := localPlatformGlue.Options

	// Allocate the host port lazily here (after Background steps such as LDAP
	// containers have already bound their host ports) to avoid TOCTOU collisions.
	ensurePlatformPort(ctx, scenarioContext.ScenarioOptions)

	logger.Debug("creating scenario scoped platform db")
	pgConfig, err := pgxpool.ParseConfig(fmt.Sprintf("postgres://postgres:changeme@localhost:%d/%s?sslmode=prefer", localPlatformOptions.postgresPort, "postgres"))
	if err != nil {
		return ctx, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pgConfig)
	if err != nil {
		return ctx, err
	}
	defer pool.Close()
	_, err = pool.Exec(context.Background(), "CREATE DATABASE "+scenarioContext.ScenarioOptions.DatabaseName)
	if err != nil {
		return ctx, err
	}

	if err := provisionKeycloak(ctx, localPlatformOptions, scenarioContext, options); err != nil {
		return ctx, err
	}

	version, exists := os.LookupEnv(platformImageEnvironment)
	if !exists {
		version = platformImageEnvironmentLocalImage
	}
	platformConfigPath, err := createPlatformConfiguration(localPlatformOptions, scenarioContext.ScenarioOptions, version == debugVersion, options.platformProvisionPath, options.ersConfig, options.httpWriteTimeout, options.authIssuers)
	if err != nil {
		return ctx, err
	}

	platformEndpoint := scenarioContext.ScenarioOptions.PlatformEndpoint

	var platformDockerCompose tc.ComposeStack
	platformReady := false

	if version == "DEBUG" { //nolint:nestif // test code debug path
		logger.Debug("starting local inline platform for debugging. This should only be used for a single scenario")
		_, platformCancel := context.WithCancel(context.Background())
		go func() {
			defer func() {
				slog.Debug("background platform process stopped")
			}()
			_ = server.Start(
				server.WithWaitForShutdownSignal(),
				server.WithConfigFile(platformConfigPath),
				server.WithConfigKey("platform"),
			)
		}()

		// Register shutdown hook to stop the platform
		scenarioContext.RegisterPlatformShutdownHook(func() error {
			logger.Debug("shutting down inline platform")
			platformCancel()
			return nil
		})

		logger.Debug("waiting for platform to start")
		if err := waitForPlatform(ctx, platformEndpoint); err != nil {
			return ctx, err
		}
	} else {
		platformComposePath, err := createPlatformComposeConfiguration(localPlatformOptions)
		if err != nil {
			return ctx, err
		}
		var composeStackFiles tc.ComposeStackFiles = []string{platformComposePath}
		composeLoggingOption := tc.WithLogger(&DockerComposeLogger{Logger: scenarioContext.TestSuiteContext.ComposeLogger})
		platformDockerCompose, err = tc.NewDockerComposeWith(composeStackFiles, composeLoggingOption)
		if err != nil {
			return ctx, err
		}
		if err := platformDockerCompose.WithEnv(map[string]string{
			"KEYS_DIR":       localPlatformOptions.KeysDir,
			"IMAGE":          version,
			"EXPOSED_PORT":   strconv.Itoa(scenarioContext.ScenarioOptions.PlatformPort),
			"CONTAINER_PORT": strconv.Itoa(defaultContainerPlatformPort),
			"CONFIG_PATH":    platformConfigPath,
			"HOSTNAME":       localPlatformOptions.Hostname,
		}).Up(ctx, tc.Wait(true)); err != nil {
			logger.Error("error standing up platform container", slog.String("error", err.Error()))
			LogComposeServices(platformDockerCompose, logger)
			_ = platformDockerCompose.Down(context.WithoutCancel(ctx), tc.RemoveOrphans(true))
			return ctx, err
		}
		defer func() {
			if !platformReady {
				capturePlatformServiceLogs(ctx, scenarioContext, platformDockerCompose)
				if downErr := platformDockerCompose.Down(context.WithoutCancel(ctx), tc.RemoveOrphans(true)); downErr != nil {
					logger.Error("error tearing down platform compose stack", slog.String("error", downErr.Error()))
				}
			}
		}()

		// Wait for platform to be ready
		logger.Debug("waiting for platform to start")
		if err := waitForPlatform(ctx, platformEndpoint); err != nil {
			return ctx, err
		}
	}

	platformSDK, err := otdf.New(
		scenarioContext.ScenarioOptions.PlatformEndpoint,
		otdf.WithInsecureSkipVerifyConn(),
		otdf.WithClientCredentials(clientID, platformClientSecret, nil),
	)
	if err != nil {
		return ctx, err
	}
	scenarioContext.SDK = platformSDK
	te, _ := platformSDK.PlatformConfiguration.TokenEndpoint()
	logger.Debug("platform configuration",
		slog.String("realm", scenarioContext.ScenarioOptions.KeycloakRealm),
		slog.String("endpoint", te))

	if options.provisionDefaultPolicy {
		if err := provisionDefaultPolicy(ctx, platformSDK); err != nil {
			return ctx, fmt.Errorf("provision default policy: %w", err)
		}
		scenarioContext.TestSuiteContext.defaultPolicyDBs[scenarioContext.ScenarioOptions.DatabaseName] = true
	}

	platformReady = true
	scenarioContext.ScenarioOptions.PlatformReady = true
	if platformDockerCompose != nil {
		attachPlatformServiceLogs(ctx, scenarioContext, platformDockerCompose)
		scenarioContext.RegisterPlatformShutdownHook(func() error {
			return platformDockerCompose.Down(context.WithoutCancel(ctx), tc.RemoveOrphans(true))
		})
	}

	return ctx, nil
}

func capturePlatformServiceLogs(ctx context.Context, scenarioContext *PlatformScenarioContext, platformDockerCompose tc.ComposeStack) {
	platformLogger := scenarioContext.TestSuiteContext.PlatformLogger
	if platformLogger == nil {
		return
	}
	logCtx := context.WithoutCancel(ctx)
	platformLogger.Info("capturing platform service logs", slog.String("service", "otdf"))
	container, err := platformDockerCompose.ServiceContainer(logCtx, "otdf")
	if err != nil {
		platformLogger.Warn("failed to get platform service container for log capture", slog.String("error", err.Error()))
		return
	}
	LogComposeService(logCtx, container, platformLogger, "otdf")
}

func attachPlatformServiceLogs(ctx context.Context, scenarioContext *PlatformScenarioContext, platformDockerCompose tc.ComposeStack) {
	if scenarioContext.TestSuiteContext.PlatformLogger == nil {
		return
	}

	scenarioContext.RegisterPlatformShutdownHook(func() error {
		capturePlatformServiceLogs(ctx, scenarioContext, platformDockerCompose)
		return nil
	})
}

func (s *LocalPlatformStepDefinitions) aEmptyLocalPlatform(ctx context.Context) (context.Context, error) {
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.commonLocalPlatform(ctx, &platformStartOptions{kcProvisionPath: kt})
}

func (s *LocalPlatformStepDefinitions) aEmptyLocalPlatformWithHTTPWriteTimeout(ctx context.Context, duration string) (context.Context, error) {
	return s.aEmptyLocalPlatformWithTemplateAndHTTPWriteTimeout(ctx, "", duration)
}

func (s *LocalPlatformStepDefinitions) aEmptyLocalPlatformWithTemplateAndHTTPWriteTimeout(ctx context.Context, platformTemplate, duration string) (context.Context, error) {
	timeout, err := time.ParseDuration(duration)
	if err != nil || timeout <= 0 {
		return ctx, fmt.Errorf("invalid HTTP write timeout %q", duration)
	}
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.commonLocalPlatform(ctx, &platformStartOptions{platformProvisionPath: &platformTemplate, kcProvisionPath: kt, httpWriteTimeout: timeout})
}

func (s *LocalPlatformStepDefinitions) aDefaultLocalPlatform(ctx context.Context) (context.Context, error) {
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.commonLocalPlatform(ctx, &platformStartOptions{
		kcProvisionPath:        kt,
		provisionDefaultPolicy: true,
	})
}

// aDefaultLocalPlatformWithTemplate provisions the demo policy of `a default local platform` on a
// platform configured from a custom template, for scenarios that need both the demo attributes and
// non-default service config.
func (s *LocalPlatformStepDefinitions) aDefaultLocalPlatformWithTemplate(ctx context.Context, platformTemplate string) (context.Context, error) {
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.commonLocalPlatform(ctx, &platformStartOptions{
		platformProvisionPath:  &platformTemplate,
		kcProvisionPath:        kt,
		provisionDefaultPolicy: true,
	})
}

func (s *LocalPlatformStepDefinitions) iUseThePlatformAs(ctx context.Context, role string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	clientIDByRole := map[string]string{
		"opentdf-admin":    "opentdf",
		"opentdf-standard": "opentdf-sdk",
		"custom-non-admin": "opentdf-custom",
		"kas-a":            "kas-a",
		"kas-b":            "kas-b",
	}

	clientID, ok := clientIDByRole[role]
	if !ok {
		return ctx, fmt.Errorf("unknown platform role %q", role)
	}

	platformSDK, err := otdf.New(
		scenarioContext.ScenarioOptions.PlatformEndpoint,
		otdf.WithInsecureSkipVerifyConn(),
		otdf.WithClientCredentials(clientID, platformClientSecret, nil),
	)
	if err != nil {
		return ctx, err
	}
	scenarioContext.SDK = platformSDK
	return ctx, nil
}

func (s *LocalPlatformStepDefinitions) aLocalPlatformWithTemplates(ctx context.Context, platformTemplate string, kcTemplate string) (context.Context, error) {
	kcTemplateBytes, err := os.ReadFile(kcTemplate)
	if err != nil {
		return ctx, err
	}
	kt := template.Must(template.New("kc").Parse(string(kcTemplateBytes)))
	return s.commonLocalPlatform(ctx, &platformStartOptions{platformProvisionPath: &platformTemplate, kcProvisionPath: kt})
}

func waitForPlatform(ctx context.Context, platformEndpoint string) error {
	const (
		requestTimeout = 200 * time.Millisecond
		pollInterval   = 100 * time.Millisecond
		// The old 31 attempts could take over 36 seconds including HTTP timeouts.
		startupTimeout = 40 * time.Second
	)
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	httpClient := &http.Client{Timeout: requestTimeout}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	healthEndpoint := platformEndpoint + "/healthz?service=all"
	slog.Debug("waiting for platform health check", slog.String("endpoint", healthEndpoint))
	for tries := 1; ; tries++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthEndpoint, nil)
		if err != nil {
			return fmt.Errorf("create platform health check: %w", err)
		}
		resp, err := httpClient.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil && resp != nil && resp.StatusCode == http.StatusOK {
			slog.Debug("platform health check passed", slog.Int("tries", tries))
			return nil
		}
		if tries%10 == 0 {
			if err != nil {
				slog.Debug("platform health check retry",
					slog.Int("tries", tries),
					slog.String("err", err.Error()))
			} else if resp != nil {
				slog.Debug("platform health check retry",
					slog.Int("tries", tries),
					slog.Int("status", resp.StatusCode))
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for platform to start: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func provisionKeycloak(ctx context.Context, suiteOptions *LocalDevOptions, scenarioContext *PlatformScenarioContext,
	startupOptions *platformStartOptions,
) error {
	scenarioOptions := scenarioContext.ScenarioOptions
	logger := scenarioContext.TestSuiteContext.Logger
	logger.Info("provision keycloak")

	var strBuffer bytes.Buffer
	var users []map[string]any
	ctxUser := scenarioContext.GetObject(userContextKey)
	if ctxUser != nil {
		userObj, ok := ctxUser.([]map[string]any)
		if !ok {
			return errors.New("keycloak users not a []map[string]any")
		}
		users = userObj
	}
	if err := startupOptions.kcProvisionPath.Execute(&strBuffer, map[string]any{
		"hostname":      suiteOptions.Hostname,
		"kcPort":        suiteOptions.keycloakPort,
		"platformPort":  scenarioOptions.PlatformPort,
		"platformPort2": scenarioOptions.PlatformPort + 1,
		"realm":         scenarioOptions.KeycloakRealm,
	}); err != nil {
		return err
	}
	if users != nil {
		var kcData map[string]interface{}
		err := yaml.Unmarshal(strBuffer.Bytes(), &kcData)
		if err != nil {
			return err
		}
		realms, realmsOk := kcData["realms"].([]interface{})
		if !realmsOk {
			return errors.New("keycloak realms not an array")
		}
		realm, ok := realms[0].(map[interface{}]interface{})
		if !ok {
			return errors.New("keycloak realm not found in realms")
		}
		realm["users"] = users
		updatedKcData, err := yaml.Marshal(kcData)
		if err != nil {
			return err
		}
		strBuffer = *bytes.NewBuffer(updatedKcData)
	}

	tmpKcFile, err := os.CreateTemp(os.TempDir(), "keycloak.yaml")
	if err != nil {
		return err
	}
	err = os.WriteFile(tmpKcFile.Name(), strBuffer.Bytes(), os.ModeTemporary)
	if err != nil {
		return err
	}
	kcData := cmd.LoadKeycloakData(tmpKcFile.Name())
	kcBasePath := fmt.Sprintf("http://%s/auth", net.JoinHostPort(suiteOptions.Hostname, strconv.Itoa(suiteOptions.keycloakPort)))
	return fixtures.SetupCustomKeycloak(ctx, fixtures.KeycloakConnectParams{
		BasePath:         kcBasePath,
		Username:         "admin",
		Password:         "changeme",
		Realm:            "",
		AllowInsecureTLS: true,
	}, kcData)
}

func provisionDefaultPolicy(ctx context.Context, sdk *otdf.SDK) error {
	nsResp, err := sdk.Namespaces.CreateNamespace(ctx, &namespaces.CreateNamespaceRequest{
		Name: "demo.com",
	})
	if err != nil {
		return fmt.Errorf("create namespace: %w", err)
	}
	nsID := nsResp.GetNamespace().GetId()

	deptResp, err := sdk.Attributes.CreateAttribute(ctx, &attributes.CreateAttributeRequest{
		NamespaceId: nsID,
		Name:        "department",
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Values:      []string{"engineering", "finance", "hr"},
	})
	if err != nil {
		return fmt.Errorf("create department attribute: %w", err)
	}

	classResp, err := sdk.Attributes.CreateAttribute(ctx, &attributes.CreateAttributeRequest{
		NamespaceId: nsID,
		Name:        "classification",
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values:      []string{"secret", "confidential", "internal", "public"},
	})
	if err != nil {
		return fmt.Errorf("create classification attribute: %w", err)
	}

	type valueMapping struct {
		selector string
		match    string
		valueID  string
	}
	var mappings []valueMapping
	for _, v := range deptResp.GetAttribute().GetValues() {
		mappings = append(mappings, valueMapping{
			selector: ".attributes.department[]",
			match:    v.GetValue(),
			valueID:  v.GetId(),
		})
	}
	for _, v := range classResp.GetAttribute().GetValues() {
		mappings = append(mappings, valueMapping{
			selector: ".attributes.classification[]",
			match:    v.GetValue(),
			valueID:  v.GetId(),
		})
	}

	for _, m := range mappings {
		_, err := sdk.SubjectMapping.CreateSubjectMapping(ctx, &subjectmapping.CreateSubjectMappingRequest{
			AttributeValueId: m.valueID,
			Actions:          []*policy.Action{{Name: "read"}},
			NewSubjectConditionSet: &subjectmapping.SubjectConditionSetCreate{
				SubjectSets: []*policy.SubjectSet{{
					ConditionGroups: []*policy.ConditionGroup{{
						BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
						Conditions: []*policy.Condition{{
							SubjectExternalSelectorValue: m.selector,
							Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
							SubjectExternalValues:        []string{m.match},
						}},
					}},
				}},
			},
		})
		if err != nil {
			return fmt.Errorf("create subject mapping for %s: %w", m.match, err)
		}
	}

	return nil
}

func createPlatformComposeConfiguration(options *LocalDevOptions) (string, error) {
	tmpFile, err := os.CreateTemp(options.CukesDir, "docker_compose.yaml")
	if err != nil {
		return "", err
	}
	_, err = tmpFile.Write([]byte(platformComposeTemplate))
	if err != nil {
		return tmpFile.Name(), err
	}

	return tmpFile.Name(), nil
}

// createPlatformConfiguration generates a platform configuration from a go text template for platform option settings
func createPlatformConfiguration(options *LocalDevOptions, scenarioOptions *LocalDevScenarioOptions, devMode bool, platformTemplatePath *string, ersConfig *ERSInlineConfig, httpWriteTimeout time.Duration, authIssuers []map[string]any) (string, error) {
	tempFileName := path.Join(options.CukesDir, "opentdf.yaml")
	platformKeysDir := options.KeysDir
	pgHost := "localhost"
	serverPort := scenarioOptions.PlatformPort
	if !devMode {
		platformKeysDir = containerKeyPath
		pgHost = options.Hostname
		serverPort = defaultContainerPlatformPort
	}
	templateSource := platformTemplate
	if platformTemplatePath != nil && *platformTemplatePath != "" {
		templateBytes, err := os.ReadFile(*platformTemplatePath)
		if err != nil {
			return tempFileName, err
		}
		templateSource = string(templateBytes)
	}
	t := template.Must(template.New("platform").Parse(templateSource))
	var strBuffer bytes.Buffer
	if err := t.Execute(&strBuffer, map[string]any{
		"hostname":         options.Hostname,
		"kcPort":           options.keycloakPort,
		"platformPort":     scenarioOptions.PlatformPort,
		"serverPort":       serverPort,
		"pgPort":           options.postgresPort,
		"pgDatabase":       scenarioOptions.DatabaseName,
		"pgHost":           pgHost,
		"platformKeysDir":  platformKeysDir,
		"authRealm":        scenarioOptions.KeycloakRealm,
		"ldapPort":         scenarioOptions.LDAPPort,
		"httpWriteTimeout": httpWriteTimeout,
	}); err != nil {
		return tempFileName, err
	}

	renderedBytes, err := patchPlatformConfiguration(strBuffer.Bytes(), options, scenarioOptions, ersConfig, authIssuers)
	if err != nil {
		return tempFileName, err
	}

	err = os.WriteFile(tempFileName, renderedBytes, os.FileMode(0o755)) //nolint:mnd // mkdir dir
	if err != nil {
		return tempFileName, err
	}

	return tempFileName, nil
}

// patchPlatformConfiguration applies scenario-specific overrides that cannot be
// expressed through the platform templates. It returns rendered unchanged when
// there is nothing to patch.
func patchPlatformConfiguration(rendered []byte, options *LocalDevOptions, scenarioOptions *LocalDevScenarioOptions, ersConfig *ERSInlineConfig, authIssuers []map[string]any) ([]byte, error) {
	if ersConfig == nil && len(authIssuers) == 0 {
		return rendered, nil
	}
	var configMap map[interface{}]interface{}
	if err := yaml.Unmarshal(rendered, &configMap); err != nil {
		return nil, fmt.Errorf("failed to parse rendered platform config: %w", err)
	}
	if ersConfig != nil {
		services, ok := configMap["services"].(map[interface{}]interface{})
		if !ok {
			return nil, errors.New("services section not found in platform config")
		}
		ersSection, err := buildEntityResolutionConfig(ersConfig, options.Hostname, scenarioOptions.LDAPPort)
		if err != nil {
			return nil, fmt.Errorf("failed to build ERS config: %w", err)
		}
		services["entityresolution"] = ersSection
	}
	if len(authIssuers) > 0 {
		if err := injectAuthIssuers(configMap, authIssuers); err != nil {
			return nil, err
		}
	}
	patched, err := yaml.Marshal(configMap)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal patched platform config: %w", err)
	}
	return patched, nil
}

func RegisterLocalPlatformStepDefinitions(ctx *godog.ScenarioContext, x *PlatformTestSuiteContext) {
	platformStepDefinitions := LocalPlatformStepDefinitions{
		PlatformCukesContext: x,
	}
	ctx.Step(`^an empty local platform$`, platformStepDefinitions.aEmptyLocalPlatform)
	ctx.Step(`^an empty local platform with HTTP write timeout "([^"]*)"$`, platformStepDefinitions.aEmptyLocalPlatformWithHTTPWriteTimeout)
	ctx.Step(`^an empty local platform with platform template "([^"]*)" and HTTP write timeout "([^"]*)"$`, platformStepDefinitions.aEmptyLocalPlatformWithTemplateAndHTTPWriteTimeout)
	ctx.Step(`^a default local platform$`, platformStepDefinitions.aDefaultLocalPlatform)
	ctx.Step(`^a default local platform with platform template "([^"]*)"$`, platformStepDefinitions.aDefaultLocalPlatformWithTemplate)
	ctx.Step(`^I use the platform as "([^"]*)"$`, platformStepDefinitions.iUseThePlatformAs)
	ctx.Step(`^a user exists with username "([^"]*)" and email "([^"]*)" and the following attributes:$`, platformStepDefinitions.aUser)
	ctx.Step(`^a local platform with platform template "([^"]*)" and keycloak template "([^"]*)"$`, platformStepDefinitions.aLocalPlatformWithTemplates)
}
