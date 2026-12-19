pub fn payload_size(payload: String, padding: Option<usize>) -> usize {
    let length = payload.clone().len();
    length + padding.unwrap()
}
