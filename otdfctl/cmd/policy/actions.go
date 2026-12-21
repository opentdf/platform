package policy

import (
	"fmt"

	"github.com/evertras/bubble-table/table"
	"github.com/opentdf/platform/otdfctl/cmd/common"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/man"
	"github.com/spf13/cobra"
)

func policyGetAction(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args)
	h := common.NewHandler(c)
	defer h.Close()

	id := c.Flags.GetOptionalID("id")
	name := c.Flags.GetOptionalString("name")
	// TODO: switch to required namespace if id not provided once namespacing is required by policy
	namespace := c.Flags.GetOptionalString("namespace")

	if id == "" && name == "" {
		cli.ExitWithError("Either 'id' or 'name' must be provided", nil)
	}

	action, err := h.GetAction(cmd.Context(), id, name, namespace)
	if err != nil {
		identifier := "id: " + id
		if id == "" {
			identifier = "name: " + name
		}
		errMsg := fmt.Sprintf("Failed to find action (%s)", identifier)
		cli.ExitWithError(errMsg, err)
	}

	rows := [][]string{
		{"Id", action.GetId()},
		{"Name", action.GetName()},
		{"Namespace", action.GetNamespace().GetFqn()},
	}
	if mdRows := getMetadataRows(action.GetMetadata()); mdRows != nil {
		rows = append(rows, mdRows...)
	}

	t := cli.NewTabular(rows...)
	common.HandleSuccess(cmd, action.GetId(), t, action)
}

func policyListActions(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args)
	h := common.NewHandler(c)
	defer h.Close()

	limit := c.Flags.GetRequiredInt32("limit")
	offset := c.Flags.GetRequiredInt32("offset")
	namespace := c.Flags.GetOptionalString("namespace")

	resp, err := h.ListActions(cmd.Context(), limit, offset, namespace)
	if err != nil {
		cli.ExitWithError("Failed to list actions", err)
	}

	if common.HandleListJSON(c, "actions_custom", resp.GetActionsCustom(), resp.GetPagination(), nil, cli.StreamListField{
		Name: "actions_standard", Items: common.ListItems(resp.GetActionsStandard()), EmptyList: cli.EmptyListOmit,
	}) {
		return
	}
	cols := []table.Column{
		cli.NewUUIDColumn(),
		table.NewFlexColumn("name", "Name", cli.FlexColumnWidthFour),
		table.NewFlexColumn("action_type", "Action Type", cli.FlexColumnWidthFour),
		table.NewFlexColumn("namespace", "Namespace", cli.FlexColumnWidthFour),
	}
	rows := []table.Row{}
	for _, a := range resp.GetActionsStandard() {
		rows = append(rows, table.NewRow(table.RowData{
			"id":          a.GetId(),
			"action_type": "standard",
			"name":        a.GetName(),
			"namespace":   a.GetNamespace().GetFqn(),
		}))
	}

	for _, a := range resp.GetActionsCustom() {
		rows = append(rows, table.NewRow(table.RowData{
			"id":          a.GetId(),
			"action_type": "custom",
			"name":        a.GetName(),
			"namespace":   a.GetNamespace().GetFqn(),
		}))
	}

	t := cli.NewTableWithRows(cols, rows)
	t = cli.WithListPaginationFooter(t, resp.GetPagination())
	common.HandleSuccess(cmd, "", t, resp)
}

func policyCreateAction(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args)
	h := common.NewHandler(c)
	defer h.Close()

	name := c.Flags.GetRequiredString("name")
	namespace := c.Flags.GetOptionalString("namespace")
	metadataLabels = c.Flags.GetStringSlice("label", metadataLabels, cli.FlagsStringSliceOptions{Min: 0})

	action, err := h.CreateAction(cmd.Context(), name, namespace, getMetadataMutable(metadataLabels))
	if err != nil {
		cli.ExitWithError("Failed to create action", err)
	}

	rows := [][]string{
		{"Id", action.GetId()},
		{"Name", action.GetName()},
		{"Namespace", action.GetNamespace().GetFqn()},
	}

	if mdRows := getMetadataRows(action.GetMetadata()); mdRows != nil {
		rows = append(rows, mdRows...)
	}

	t := cli.NewTabular(rows...)
	common.HandleSuccess(cmd, action.GetId(), t, action)
}

func policyDeleteAction(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args)
	h := common.NewHandler(c)
	defer h.Close()

	id := c.Flags.GetRequiredID("id")
	force := c.Flags.GetOptionalBool("force")
	ctx := cmd.Context()

	action, err := h.GetAction(ctx, id, "", "")
	if err != nil {
		errMsg := fmt.Sprintf("Failed to find action (%s)", id)
		cli.ExitWithError(errMsg, err)
	}

	cli.ConfirmAction(cli.ActionDelete, "action", id, force)

	err = h.DeleteAction(ctx, id)
	if err != nil {
		errMsg := fmt.Sprintf("Failed to delete action (%s)", id)
		cli.ExitWithError(errMsg, err)
	}
	rows := [][]string{
		{"Id", id},
		{"Name", action.GetName()},
		{"Namespace", action.GetNamespace().GetFqn()},
	}
	if mdRows := getMetadataRows(action.GetMetadata()); mdRows != nil {
		rows = append(rows, mdRows...)
	}
	t := cli.NewTabular(rows...)
	common.HandleSuccess(cmd, id, t, action)
}

func policyUpdateAction(cmd *cobra.Command, args []string) {
	c := cli.New(cmd, args)
	h := common.NewHandler(c)
	defer h.Close()

	id := c.Flags.GetRequiredID("id")
	name := c.Flags.GetOptionalString("name")
	metadataLabels = c.Flags.GetStringSlice("label", metadataLabels, cli.FlagsStringSliceOptions{Min: 0})

	updated, err := h.UpdateAction(
		cmd.Context(),
		id,
		name,
		getMetadataMutable(metadataLabels),
		getMetadataUpdateBehavior(),
	)
	if err != nil {
		cli.ExitWithError("Failed to update action", err)
	}
	rows := [][]string{
		{"Id", id},
		{"Name", updated.GetName()},
		{"Namespace", updated.GetNamespace().GetFqn()},
	}
	if mdRows := getMetadataRows(updated.GetMetadata()); mdRows != nil {
		rows = append(rows, mdRows...)
	}
	t := cli.NewTabular(rows...)

	common.HandleSuccess(cmd, id, t, updated)
}

func injectNamespaceFlag(doc *man.Doc) {
	doc.Flags().StringP(
		doc.GetDocFlag("namespace").Name,
		doc.GetDocFlag("namespace").Shorthand,
		doc.GetDocFlag("namespace").Default,
		doc.GetDocFlag("namespace").Description,
	)
}

func initActionsCommands() {
	getDoc := man.Docs.GetCommand("policy/actions/get",
		man.WithRun(policyGetAction),
	)
	getDoc.Flags().StringP(
		getDoc.GetDocFlag("id").Name,
		getDoc.GetDocFlag("id").Shorthand,
		getDoc.GetDocFlag("id").Default,
		getDoc.GetDocFlag("id").Description,
	)
	getDoc.Flags().StringP(
		getDoc.GetDocFlag("name").Name,
		getDoc.GetDocFlag("name").Shorthand,
		getDoc.GetDocFlag("name").Default,
		getDoc.GetDocFlag("name").Description,
	)
	injectNamespaceFlag(getDoc)

	listDoc := man.Docs.GetCommand("policy/actions/list",
		man.WithRun(policyListActions),
	)
	injectNamespaceFlag(listDoc)
	injectListPaginationFlags(listDoc)

	createDoc := man.Docs.GetCommand("policy/actions/create",
		man.WithRun(policyCreateAction),
	)
	createDoc.Flags().StringP(
		createDoc.GetDocFlag("name").Name,
		createDoc.GetDocFlag("name").Shorthand,
		createDoc.GetDocFlag("name").Default,
		createDoc.GetDocFlag("name").Description,
	)
	injectNamespaceFlag(createDoc)
	injectLabelFlags(&createDoc.Command, false)

	updateDoc := man.Docs.GetCommand("policy/actions/update",
		man.WithRun(policyUpdateAction),
	)
	updateDoc.Flags().StringP(
		updateDoc.GetDocFlag("id").Name,
		updateDoc.GetDocFlag("id").Shorthand,
		updateDoc.GetDocFlag("id").Default,
		updateDoc.GetDocFlag("id").Description,
	)
	updateDoc.Flags().StringP(
		updateDoc.GetDocFlag("name").Name,
		updateDoc.GetDocFlag("name").Shorthand,
		updateDoc.GetDocFlag("name").Default,
		updateDoc.GetDocFlag("name").Description,
	)
	injectLabelFlags(&updateDoc.Command, true)

	deleteDoc := man.Docs.GetCommand("policy/actions/delete",
		man.WithRun(policyDeleteAction),
	)
	deleteDoc.Flags().StringP(
		deleteDoc.GetDocFlag("id").Name,
		deleteDoc.GetDocFlag("id").Shorthand,
		deleteDoc.GetDocFlag("id").Default,
		deleteDoc.GetDocFlag("id").Description,
	)
	deleteDoc.Flags().Bool(
		deleteDoc.GetDocFlag("force").Name,
		false,
		deleteDoc.GetDocFlag("force").Description,
	)

	policyActionsDoc := man.Docs.GetCommand("policy/actions",
		man.WithSubcommands(
			getDoc,
			listDoc,
			createDoc,
			updateDoc,
			deleteDoc,
		),
	)
	Cmd.AddCommand(&policyActionsDoc.Command)
}
