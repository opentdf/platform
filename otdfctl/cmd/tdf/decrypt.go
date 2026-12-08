package tdf

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/otdfctl/cmd/common"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/man"
	"github.com/opentdf/platform/otdfctl/pkg/streamio"
	"github.com/spf13/cobra"
)

const (
	decryptedOutputFileMode        = 0o600
	sessionEncryptionMechanismFlag = "session-encryption-mechanism"
	sessionKeyAlgorithmFlag        = "session-key-algorithm"
)

var (
	assertionVerification string
	kasAllowList          []string

	decryptDoc = man.Docs.GetCommand("decrypt", man.WithRun(decryptRun))
	DecryptCmd = &decryptDoc.Command
)

func resolveSessionEncryptionMechanism(cmd *cobra.Command) (ocrypto.KeyType, error) {
	mechanismChanged := cmd.Flags().Changed(sessionEncryptionMechanismFlag)
	legacyChanged := cmd.Flags().Changed(sessionKeyAlgorithmFlag)
	if mechanismChanged && legacyChanged {
		return "", errors.New("cannot specify both --session-encryption-mechanism and --session-key-algorithm; use --session-encryption-mechanism")
	}

	var raw string
	var err error
	switch {
	case mechanismChanged:
		raw, err = cmd.Flags().GetString(sessionEncryptionMechanismFlag)
	case legacyChanged:
		raw, err = cmd.Flags().GetString(sessionKeyAlgorithmFlag)
	default:
		return "", nil
	}
	if err != nil {
		return "", err
	}

	kt, err := ocrypto.ParseKeyType(raw)
	if err != nil || (!ocrypto.IsRSAKeyType(kt) && !ocrypto.IsECKeyType(kt) && !ocrypto.IsMLKEMKeyType(kt)) {
		return "", fmt.Errorf(
			"unsupported session encryption mechanism %q: supported values are rsa:2048, rsa:3072, rsa:4096, ec:secp256r1, ec:secp384r1, ec:secp521r1, mlkem:768, mlkem:1024",
			raw,
		)
	}
	return kt, nil
}

func decryptRun(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args, cli.WithPrintJSON())

	sessionEncryptionMechanism, err := resolveSessionEncryptionMechanism(cmd)
	if err != nil {
		cli.ExitWithError("Invalid session encryption mechanism", err)
	}

	h := common.NewHandler(c)
	defer h.Close()

	output := c.Flags.GetOptionalString("out")
	disableAssertionVerification := c.Flags.GetOptionalBool("no-verify-assertions")

	// Prefer the file argument over piped input.
	var tdfFile string
	if len(args) > 0 {
		tdfFile = args[0]
	}
	in, closeIn, err := streamio.OpenSeekable(tdfFile)
	switch {
	case errors.Is(err, streamio.ErrNoInput):
		cli.ExitWithError("Must provide ONE of the following to decrypt: [file argument, stdin input]", err)
	case err != nil:
		cli.ExitWithError("Failed to read file:", err)
	}
	defer closeIn()

	// cli.ExitWithError calls os.Exit, which skips deferred functions, so both
	// the input and the partial output have to be discarded first. closeIn is
	// what removes the spool, when there is one -- a piped TDF is spooled to get
	// a seekable view of it, while a file argument or a redirect is not.
	// Declared before the destination exists so every exit below can use it.
	var outFile *streamio.OutputFile
	fail := func(msg string, err error) {
		if outFile != nil {
			outFile.Cleanup()
		}
		closeIn()
		cli.ExitWithError(msg, err)
	}

	// Resolve the destination before decrypting, so the plaintext streams
	// straight to it rather than accumulating in memory first.
	var dest io.Writer = os.Stdout
	if output != "" {
		outFile, err = streamio.NewOutputFile(output, decryptedOutputFileMode)
		if err != nil {
			fail("Failed to write decrypted data to file", err)
		}
		defer outFile.Cleanup()
		dest = outFile
	}

	ignoreAllowlist := len(kasAllowList) == 1 && kasAllowList[0] == "*"

	err = h.Decrypt(c.Context(), dest, in, handlers.DecryptOptions{
		AssertionVerificationKeysFile: assertionVerification,
		DisableAssertionCheck:         disableAssertionVerification,
		SessionEncryptionMechanism:    sessionEncryptionMechanism,
		KASAllowList:                  kasAllowList,
		IgnoreAllowlist:               ignoreAllowlist,
	})
	if err != nil {
		fail("Failed to decrypt file", err)
	}

	if outFile != nil {
		if err := outFile.Commit(); err != nil {
			fail("Failed to write decrypted data to file", err)
		}
	}
}

func InitDecryptCommand() {
	decryptDoc.Flags().StringP(
		decryptDoc.GetDocFlag("out").Name,
		decryptDoc.GetDocFlag("out").Shorthand,
		decryptDoc.GetDocFlag("out").Default,
		decryptDoc.GetDocFlag("out").Description,
	)
	// deprecated flag
	decryptDoc.Flags().StringP(
		decryptDoc.GetDocFlag("tdf-type").Name,
		decryptDoc.GetDocFlag("tdf-type").Shorthand,
		decryptDoc.GetDocFlag("tdf-type").Default,
		decryptDoc.GetDocFlag("tdf-type").Description,
	)
	decryptDoc.Flags().StringVarP(
		&assertionVerification,
		decryptDoc.GetDocFlag("with-assertion-verification-keys").Name,
		decryptDoc.GetDocFlag("with-assertion-verification-keys").Shorthand,
		"",
		decryptDoc.GetDocFlag("with-assertion-verification-keys").Description,
	)
	decryptDoc.Flags().String(
		decryptDoc.GetDocFlag(sessionEncryptionMechanismFlag).Name,
		decryptDoc.GetDocFlag(sessionEncryptionMechanismFlag).Default,
		decryptDoc.GetDocFlag(sessionEncryptionMechanismFlag).Description,
	)
	decryptDoc.Flags().String(
		decryptDoc.GetDocFlag(sessionKeyAlgorithmFlag).Name,
		decryptDoc.GetDocFlag(sessionKeyAlgorithmFlag).Default,
		decryptDoc.GetDocFlag(sessionKeyAlgorithmFlag).Description,
	)
	if err := decryptDoc.Flags().MarkDeprecated(
		decryptDoc.GetDocFlag(sessionKeyAlgorithmFlag).Name,
		"use --session-encryption-mechanism instead",
	); err != nil {
		panic(fmt.Sprintf("failed to mark %s flag deprecated: %v", sessionKeyAlgorithmFlag, err))
	}
	decryptDoc.Flags().Bool(
		decryptDoc.GetDocFlag("no-verify-assertions").Name,
		decryptDoc.GetDocFlag("no-verify-assertions").DefaultAsBool(),
		decryptDoc.GetDocFlag("no-verify-assertions").Description,
	)
	decryptDoc.Flags().StringSliceVarP(
		&kasAllowList,
		decryptDoc.GetDocFlag("kas-allowlist").Name,
		decryptDoc.GetDocFlag("kas-allowlist").Shorthand,
		nil,
		decryptDoc.GetDocFlag("kas-allowlist").Description,
	)

	decryptDoc.GroupID = TDF
}
