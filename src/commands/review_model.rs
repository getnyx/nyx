use serde::Deserialize;

pub(super) const NODE_WIDTH: usize = 6;
pub(super) const SUMMARY_WIDTH: usize = 6;

const CLASS_COUNT: usize = 3;
const MAX_GROUP_MEMBERS: usize = 4;
const MAX_LAYERS: usize = 8;
const MAX_LAYER_WIDTH: usize = 256;
const MAX_PARAMETERS: usize = 262_144;
const MAX_PARAMETER_MAGNITUDE: f64 = 1_000_000.0;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewModel {
    schema_version: u32,
    finding: Option<Network>,
    group: Option<GroupModel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupModel {
    architecture: GroupArchitecture,
    encoder: Network,
    classifier: Network,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GroupArchitecture {
    DeepSets,
    ContextGnn,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer {
    weights: Vec<Vec<f64>>,
    bias: Vec<f64>,
}

impl ReviewModel {
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err(format!(
                "unsupported review model schema version {}",
                self.schema_version
            ));
        }
        if self.finding.is_none() && self.group.is_none() {
            return Err("review model must contain a finding or group head".into());
        }
        let mut parameters = 0;
        if let Some(finding) = &self.finding {
            let width = finding.validate("finding", NODE_WIDTH, &mut parameters)?;
            check_class_count("finding", width)?;
        }
        if let Some(group) = &self.group {
            let width = group.encoder.validate(
                "group encoder",
                group.architecture.input_width(),
                &mut parameters,
            )?;
            let width = group.classifier.validate(
                "group classifier",
                2 * width + SUMMARY_WIDTH,
                &mut parameters,
            )?;
            check_class_count("group classifier", width)?;
        }
        Ok(())
    }

    /// Returns probabilities in the order keep, promote, demote.
    pub(super) fn finding(&self, features: &[f64; NODE_WIDTH]) -> Option<[f64; CLASS_COUNT]> {
        softmax(self.finding.as_ref()?.evaluate(features, false)?)
    }

    /// Returns probabilities in the order keep, increase, critical.
    pub(super) fn group(
        &self,
        members: &[[f64; NODE_WIDTH]],
        affinity: &[Vec<f64>],
        summary: &[f64; SUMMARY_WIDTH],
    ) -> Option<[f64; CLASS_COUNT]> {
        let group = self.group.as_ref()?;
        let size = members.len();
        if !(2..=MAX_GROUP_MEMBERS).contains(&size)
            || !valid_affinity(affinity, size)
            || !members.iter().flatten().all(|value| value.is_finite())
        {
            return None;
        }

        let mut mean = Vec::new();
        let mut max = Vec::new();
        for (index, member) in members.iter().enumerate() {
            let mut input = Vec::with_capacity(group.architecture.input_width());
            input.extend_from_slice(member);
            if matches!(group.architecture, GroupArchitecture::ContextGnn) {
                input.extend_from_slice(&neighbor_mean(members, &affinity[index], index));
            }
            let encoding = group.encoder.evaluate(&input, true)?;
            if index == 0 {
                mean.resize(encoding.len(), 0.0_f64);
                max.resize(encoding.len(), f64::NEG_INFINITY);
            }
            for ((mean, max), value) in mean.iter_mut().zip(&mut max).zip(encoding) {
                *mean += value / size as f64;
                *max = max.max(value);
            }
        }
        mean.extend(max);
        mean.extend_from_slice(summary);
        softmax(group.classifier.evaluate(&mean, false)?)
    }
}

impl GroupArchitecture {
    fn input_width(self) -> usize {
        match self {
            Self::DeepSets => NODE_WIDTH,
            Self::ContextGnn => 2 * NODE_WIDTH,
        }
    }
}

impl Network {
    fn validate(
        &self,
        name: &str,
        input_width: usize,
        parameters: &mut usize,
    ) -> Result<usize, String> {
        if !(1..=MAX_LAYERS).contains(&self.layers.len()) {
            return Err(format!("{name} must contain 1 to {MAX_LAYERS} layers"));
        }
        let mut input_width = input_width;
        for (index, layer) in self.layers.iter().enumerate() {
            let width = layer.bias.len();
            if !(1..=MAX_LAYER_WIDTH).contains(&width)
                || layer.weights.len() != width
                || layer.weights.iter().any(|row| row.len() != input_width)
            {
                return Err(format!(
                    "{name} layer {} has invalid dimensions for input width {input_width}",
                    index + 1
                ));
            }
            *parameters += width * (input_width + 1);
            if *parameters > MAX_PARAMETERS {
                return Err(format!(
                    "review model exceeds the {MAX_PARAMETERS} parameter limit"
                ));
            }
            if layer
                .weights
                .iter()
                .flatten()
                .chain(&layer.bias)
                .any(|value| !value.is_finite() || value.abs() > MAX_PARAMETER_MAGNITUDE)
            {
                return Err(format!(
                    "{name} layer {} contains a non-finite or out-of-range parameter",
                    index + 1
                ));
            }
            input_width = width;
        }
        Ok(input_width)
    }

    fn evaluate(&self, input: &[f64], activate_output: bool) -> Option<Vec<f64>> {
        if !input.iter().all(|value| value.is_finite()) || self.layers.is_empty() {
            return None;
        }
        let mut activations = input.to_vec();
        let last = self.layers.len() - 1;
        for (index, layer) in self.layers.iter().enumerate() {
            if layer.weights.len() != layer.bias.len() {
                return None;
            }
            let mut output = Vec::with_capacity(layer.bias.len());
            for (row, &bias) in layer.weights.iter().zip(&layer.bias) {
                if row.len() != activations.len() {
                    return None;
                }
                let value = row
                    .iter()
                    .zip(&activations)
                    .fold(bias, |total, (weight, activation)| {
                        total + weight * activation
                    });
                if !value.is_finite() {
                    return None;
                }
                output.push(if index < last || activate_output {
                    value.max(0.0)
                } else {
                    value
                });
            }
            activations = output;
        }
        Some(activations)
    }
}

fn check_class_count(name: &str, width: usize) -> Result<(), String> {
    if width == CLASS_COUNT {
        Ok(())
    } else {
        Err(format!("{name} must output {CLASS_COUNT} scores"))
    }
}

fn softmax(logits: Vec<f64>) -> Option<[f64; CLASS_COUNT]> {
    let logits: [f64; CLASS_COUNT] = logits.try_into().ok()?;
    let max = logits.into_iter().fold(f64::NEG_INFINITY, f64::max);
    let weights = logits.map(|logit| (logit - max).exp());
    let sum = weights.iter().sum::<f64>();
    Some(weights.map(|weight| weight / sum))
}

fn valid_affinity(affinity: &[Vec<f64>], size: usize) -> bool {
    if affinity.len() != size || affinity.iter().any(|row| row.len() != size) {
        return false;
    }
    affinity.iter().enumerate().all(|(index, row)| {
        row.iter().enumerate().all(|(other, &weight)| {
            weight.is_finite() && weight >= 0.0 && weight == affinity[other][index]
        })
    })
}

fn neighbor_mean(
    members: &[[f64; NODE_WIDTH]],
    weights: &[f64],
    index: usize,
) -> [f64; NODE_WIDTH] {
    let mut mean = [0.0; NODE_WIDTH];
    // Scaling each row by its largest edge preserves normalized weights and
    // prevents the sum of large but finite edge weights from overflowing.
    let max = weights
        .iter()
        .enumerate()
        .filter(|&(other, _)| other != index)
        .map(|(_, &weight)| weight)
        .fold(0.0, f64::max);
    if max == 0.0 {
        return mean;
    }
    let sum: f64 = weights
        .iter()
        .enumerate()
        .filter(|&(other, _)| other != index)
        .map(|(_, &weight)| weight / max)
        .sum();
    for (other, (member, &weight)) in members.iter().zip(weights).enumerate() {
        if other != index {
            let normalized = (weight / max) / sum;
            for (value, feature) in mean.iter_mut().zip(member) {
                *value += normalized * feature;
            }
        }
    }
    mean
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(weights: Vec<Vec<f64>>, bias: Vec<f64>) -> Network {
        Network {
            layers: vec![Layer { weights, bias }],
        }
    }

    fn group_model(architecture: GroupArchitecture) -> ReviewModel {
        let mut encoder_weights = vec![0.0; architecture.input_width()];
        encoder_weights[0] = 1.0;
        if matches!(architecture, GroupArchitecture::ContextGnn) {
            encoder_weights[NODE_WIDTH] = 2.0;
        }
        let mut classifier_weights = vec![vec![0.0; 2 + SUMMARY_WIDTH]; CLASS_COUNT];
        classifier_weights[1][0] = 1.0;
        classifier_weights[1][2] = 1.0;
        classifier_weights[2][1] = 1.0;
        ReviewModel {
            schema_version: 1,
            finding: None,
            group: Some(GroupModel {
                architecture,
                encoder: network(vec![encoder_weights], vec![-1.0]),
                classifier: network(classifier_weights, vec![0.0; CLASS_COUNT]),
            }),
        }
    }

    fn member(feature: f64) -> [f64; NODE_WIDTH] {
        let mut member = [0.0; NODE_WIDTH];
        member[0] = feature;
        member
    }

    fn assert_close(actual: [f64; CLASS_COUNT], expected: [f64; CLASS_COUNT]) {
        for (actual, expected) in actual.into_iter().zip(expected) {
            assert!((actual - expected).abs() < 1e-12, "{actual} != {expected}");
        }
    }

    #[test]
    fn finding_uses_hidden_relu_and_stable_linear_softmax() {
        let mut model = ReviewModel {
            schema_version: 1,
            finding: Some(network(vec![vec![0.0; NODE_WIDTH]], vec![-2.0])),
            group: None,
        };
        model.finding.as_mut().unwrap().layers.push(Layer {
            weights: vec![vec![1.0], vec![-1.0], vec![0.0]],
            bias: vec![999.0, 1_000.0, -1_000.0],
        });
        model.validate().unwrap();
        let expected_promote = 1.0 / (1.0 + (-1.0_f64).exp());
        assert_close(
            model.finding(&member(0.0)).unwrap(),
            [1.0 - expected_promote, expected_promote, 0.0],
        );
        assert!(model.finding(&member(f64::NAN)).is_none());
    }

    #[test]
    fn group_scores_are_invariant_under_member_and_matrix_permutation() {
        let members = [member(0.0), member(2.0), member(4.0)];
        let affinity = vec![
            vec![0.0, 1.0, 3.0],
            vec![1.0, 0.0, 2.0],
            vec![3.0, 2.0, 0.0],
        ];
        let order = [2, 0, 1];
        let permuted_members = order.map(|index| members[index]);
        let permuted_affinity: Vec<Vec<f64>> = order
            .iter()
            .map(|&index| order.iter().map(|&other| affinity[index][other]).collect())
            .collect();
        let mut summary = [0.0; SUMMARY_WIDTH];
        summary[0] = 0.2;

        for architecture in [GroupArchitecture::DeepSets, GroupArchitecture::ContextGnn] {
            let model = group_model(architecture);
            model.validate().unwrap();
            let original = model.group(&members, &affinity, &summary).unwrap();
            let reordered = model
                .group(&permuted_members, &permuted_affinity, &summary)
                .unwrap();
            assert_close(original, reordered);
        }

        let deep_sets = group_model(GroupArchitecture::DeepSets);
        assert_close(
            deep_sets.group(&members, &affinity, &summary).unwrap(),
            softmax(vec![0.0, 4.0 / 3.0 + 0.2, 3.0]).unwrap(),
        );
        let gnn = group_model(GroupArchitecture::ContextGnn);
        assert_close(
            gnn.group(&members, &affinity, &summary).unwrap(),
            softmax(vec![
                0.0,
                (6.0 + 19.0 / 3.0 + 23.0 / 5.0) / 3.0 + 0.2,
                19.0 / 3.0,
            ])
            .unwrap(),
        );
        let isolated = vec![vec![f64::MAX, 0.0, 0.0], vec![0.0; 3], vec![0.0; 3]];
        assert_close(
            gnn.group(&members, &isolated, &summary).unwrap(),
            deep_sets.group(&members, &affinity, &summary).unwrap(),
        );
    }

    #[test]
    fn group_rejects_malformed_inputs() {
        let model = group_model(GroupArchitecture::ContextGnn);
        let summary = [0.0; SUMMARY_WIDTH];
        let members = [member(1.0), member(2.0)];
        assert!(model.group(&members, &[vec![0.0; 2]], &summary).is_none());
        assert!(model.group(&members[..1], &[vec![0.0]], &summary).is_none());
        let five_member_affinity = vec![vec![0.0; 5]; 5];
        assert!(
            model
                .group(&[member(0.0); 5], &five_member_affinity, &summary)
                .is_none()
        );
        for affinity in [
            [vec![0.0], vec![0.0; 2]],
            [vec![0.0, 1.0], vec![0.0, 0.0]],
            [vec![0.0, -1.0], vec![-1.0, 0.0]],
            [vec![0.0, f64::NAN], vec![f64::NAN, 0.0]],
        ] {
            assert!(model.group(&members, &affinity, &summary).is_none());
        }
        assert!(
            model
                .group(
                    &members,
                    &[vec![0.0; 2], vec![0.0; 2]],
                    &[f64::INFINITY; SUMMARY_WIDTH]
                )
                .is_none()
        );
    }

    #[test]
    fn validates_schema_dimensions_and_parameters() {
        let model: ReviewModel = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "group": {
                "architecture": "context_gnn",
                "encoder": {"layers": [{"weights": [vec![0.0; 12]], "bias": [0.0]}]},
                "classifier": {"layers": [{"weights": vec![vec![0.0; 8]; 3], "bias": vec![0.0; 3]}]}
            }
        }))
        .unwrap();
        model.validate().unwrap();
        let no_heads: ReviewModel = serde_json::from_str(r#"{"schema_version":1}"#).unwrap();
        assert!(no_heads.validate().unwrap_err().contains("head"));
        assert!(
            serde_json::from_str::<ReviewModel>(r#"{"schema_version":1,"unknown":0}"#).is_err()
        );
        assert!(
            serde_json::from_str::<ReviewModel>(
                r#"{"schema_version":1,"finding":{"layers":[],"unknown":0}}"#
            )
            .is_err()
        );
        let mut model = group_model(GroupArchitecture::ContextGnn);
        model.schema_version = 2;
        assert!(model.validate().unwrap_err().contains("schema version"));
        model.schema_version = 1;
        let encoder = &mut model.group.as_mut().unwrap().encoder.layers[0];
        encoder.weights[0][0] = f64::INFINITY;
        assert!(model.validate().unwrap_err().contains("parameter"));
        let encoder = &mut model.group.as_mut().unwrap().encoder.layers[0];
        encoder.weights[0][0] = MAX_PARAMETER_MAGNITUDE + 1.0;
        assert!(model.validate().unwrap_err().contains("parameter"));
        let encoder = &mut model.group.as_mut().unwrap().encoder.layers[0];
        encoder.weights[0].pop();
        assert!(model.validate().unwrap_err().contains("dimensions"));
    }
}
