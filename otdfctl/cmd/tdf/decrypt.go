package tdf

import (
	"errors"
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

const decryptedOutputFileMode = 0o600

var (
	assertionVerification string
	kasAllowList          []string
	decryptOffset         int64
	decryptLength         int64

	decryptDoc = man.Docs.GetCommand("decrypt", man.WithRun(decryptRun))
	DecryptCmd = &decryptDoc.Command
)

func decryptRun(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args, cli.WithPrintJSON())
	h := common.NewHandler(c)
	defer h.Close()

	output := c.Flags.GetOptionalString("out")
	disableAssertionVerification, enableAssertionVerification := assertionCheckFlags(cmd)
	sessionKeyAlgStr := c.Flags.GetOptionalString("session-key-algorithm")
	var sessionKeyAlgorithm ocrypto.KeyType
	switch sessionKeyAlgStr {
	case string(ocrypto.RSA2048Key):
		sessionKeyAlgorithm = ocrypto.RSA2048Key
	case string(ocrypto.EC256Key):
		sessionKeyAlgorithm = ocrypto.EC256Key
	case string(ocrypto.EC384Key):
		sessionKeyAlgorithm = ocrypto.EC384Key
	case string(ocrypto.EC521Key):
		sessionKeyAlgorithm = ocrypto.EC521Key
	case string(ocrypto.MLKEM768Key):
		sessionKeyAlgorithm = ocrypto.MLKEM768Key
	case string(ocrypto.MLKEM1024Key):
		sessionKeyAlgorithm = ocrypto.MLKEM1024Key
	default:
		sessionKeyAlgorithm = ocrypto.RSA2048Key
	}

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
		EnableAssertionCheck:          enableAssertionVerification,
		SessionKeyAlgorithm:           sessionKeyAlgorithm,
		KASAllowList:                  kasAllowList,
		IgnoreAllowlist:               ignoreAllowlist,
		RangeOffset:                   decryptOffset,
		RangeLimit:                    &decryptLength,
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
	decryptDoc.PreRunE = validateDecryptFlags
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
		decryptDoc.GetDocFlag("session-key-algorithm").Name,
		decryptDoc.GetDocFlag("session-key-algorithm").Default,
		decryptDoc.GetDocFlag("session-key-algorithm").Description,
	)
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

	decryptDoc.Flags().Int64Var(
		&decryptOffset,
		decryptDoc.GetDocFlag("offset").Name,
		0,
		decryptDoc.GetDocFlag("offset").Description,
	)
	decryptDoc.Flags().Int64Var(
		&decryptLength,
		decryptDoc.GetDocFlag("length").Name,
		-1,
		decryptDoc.GetDocFlag("length").Description,
	)

	decryptDoc.GroupID = TDF
}

func validateDecryptFlags(cmd *cobra.Command, _ []string) error {
	const flag = "with-assertion-verification-keys"
	path, err := cmd.Flags().GetString(flag)
	if err != nil {
		return err
	}
	if cmd.Flags().Changed(flag) && path == "" {
		return errors.New("--with-assertion-verification-keys requires a non-empty path")
	}
	return nil
}

func assertionCheckFlags(cmd *cobra.Command) (bool, bool) {
	disable, _ := cmd.Flags().GetBool("no-verify-assertions")
	enable := cmd.Flags().Changed("no-verify-assertions") && !disable
	return disable, enable
}
