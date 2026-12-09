package authorization

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/opentdf/platform/protocol/go/authorization"
	"github.com/opentdf/platform/protocol/go/entity"
	ers "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	ent "github.com/opentdf/platform/service/entity"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// The v1 and v2 entity oneof field numbers differ; wire conversion is unsafe.
func entityFromAuthorization(input *authorization.Entity) (*entity.Entity, error) {
	if input == nil || len(input.ProtoReflect().GetUnknown()) != 0 {
		return nil, errors.New("invalid entity")
	}
	output := &entity.Entity{EphemeralId: input.GetId()}
	switch input.GetCategory() {
	case authorization.Entity_CATEGORY_UNSPECIFIED:
		output.Category = entity.Entity_CATEGORY_UNSPECIFIED
	case authorization.Entity_CATEGORY_SUBJECT:
		output.Category = entity.Entity_CATEGORY_SUBJECT
	case authorization.Entity_CATEGORY_ENVIRONMENT:
		output.Category = entity.Entity_CATEGORY_ENVIRONMENT
	default:
		return nil, fmt.Errorf("unsupported entity category %d", input.GetCategory())
	}
	switch value := input.GetEntityType().(type) {
	case *authorization.Entity_EmailAddress:
		if value == nil {
			return nil, errors.New("invalid email entity")
		}
		output.EntityType = &entity.Entity_EmailAddress{EmailAddress: value.EmailAddress}
	case *authorization.Entity_UserName:
		if value == nil {
			return nil, errors.New("invalid username entity")
		}
		output.EntityType = &entity.Entity_UserName{UserName: value.UserName}
	case *authorization.Entity_Claims:
		if value == nil || value.Claims == nil {
			return nil, errors.New("invalid claims entity")
		}
		output.EntityType = &entity.Entity_Claims{Claims: value.Claims}
	case *authorization.Entity_ClientId:
		if value == nil {
			return nil, errors.New("invalid client entity")
		}
		output.EntityType = &entity.Entity_ClientId{ClientId: value.ClientId}
	default:
		return nil, errors.New("entity type is missing or unsupported by ERS v2")
	}
	return output, nil
}

func authorizationChainFromEntity(input *entity.EntityChain) (*authorization.EntityChain, error) {
	if input == nil || len(input.ProtoReflect().GetUnknown()) != 0 {
		return nil, errors.New("invalid entity chain")
	}
	output := &authorization.EntityChain{Id: input.GetEphemeralId(), Entities: make([]*authorization.Entity, 0, len(input.GetEntities()))}
	for _, item := range input.GetEntities() {
		if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
			return nil, errors.New("invalid entity in chain")
		}
		converted := &authorization.Entity{Id: item.GetEphemeralId()}
		switch item.GetCategory() {
		case entity.Entity_CATEGORY_UNSPECIFIED:
			converted.Category = authorization.Entity_CATEGORY_UNSPECIFIED
		case entity.Entity_CATEGORY_SUBJECT:
			converted.Category = authorization.Entity_CATEGORY_SUBJECT
		case entity.Entity_CATEGORY_ENVIRONMENT:
			converted.Category = authorization.Entity_CATEGORY_ENVIRONMENT
		default:
			return nil, fmt.Errorf("unsupported entity category %d", item.GetCategory())
		}
		switch value := item.GetEntityType().(type) {
		case *entity.Entity_EmailAddress:
			if value == nil {
				return nil, errors.New("invalid email entity")
			}
			converted.EntityType = &authorization.Entity_EmailAddress{EmailAddress: value.EmailAddress}
		case *entity.Entity_UserName:
			if value == nil {
				return nil, errors.New("invalid username entity")
			}
			converted.EntityType = &authorization.Entity_UserName{UserName: value.UserName}
		case *entity.Entity_Claims:
			if value == nil || value.Claims == nil {
				return nil, errors.New("invalid claims entity")
			}
			converted.EntityType = &authorization.Entity_Claims{Claims: value.Claims}
		case *entity.Entity_ClientId:
			if value == nil {
				return nil, errors.New("invalid client entity")
			}
			converted.EntityType = &authorization.Entity_ClientId{ClientId: value.ClientId}
		default:
			return nil, errors.New("entity type is missing or unsupported by authorization v1")
		}
		output.Entities = append(output.Entities, converted)
	}
	return output, nil
}

// Claims-mode ERS represents non-claims entities by serializing the input.
// Translate only exact serialized v2 inputs, not arbitrary ERS properties, so
// legacy selectors such as .id retain their v1 meaning without inventing claims.
func legacyEntityProperties(resp *ers.ResolveEntitiesResponse, inputs []*authorization.Entity, converted []*entity.Entity) (*ers.ResolveEntitiesResponse, error) {
	output := &ers.ResolveEntitiesResponse{}
	proto.Merge(output, resp)
	byID := make(map[string]int, len(inputs))
	for i, input := range inputs {
		id := input.GetId()
		if id == "" {
			id = ent.EntityIDPrefix + strconv.Itoa(i)
		}
		// Ambiguous IDs must not be interpreted as a different entity.
		if _, exists := byID[id]; exists {
			byID[id] = -1
		} else {
			byID[id] = i
		}
	}
	for _, representation := range output.GetEntityRepresentations() {
		i, ok := byID[representation.GetOriginalId()]
		if !ok || i < 0 || converted[i].GetClaims() != nil {
			continue
		}
		v2JSON, err := protojson.Marshal(converted[i])
		if err != nil {
			return nil, err
		}
		var v2Props structpb.Struct
		if err := v2Props.UnmarshalJSON(v2JSON); err != nil {
			return nil, err
		}
		for j, props := range representation.GetAdditionalProps() {
			if !proto.Equal(props, &v2Props) {
				continue
			}
			v1JSON, err := protojson.Marshal(inputs[i])
			if err != nil {
				return nil, err
			}
			var v1Props structpb.Struct
			if err := v1Props.UnmarshalJSON(v1JSON); err != nil {
				return nil, err
			}
			representation.AdditionalProps[j] = &v1Props
		}
	}
	return output, nil
}
