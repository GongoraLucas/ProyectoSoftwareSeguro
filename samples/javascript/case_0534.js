function process_booking_534(lab, actor, price) {
    const output = lab.checkout("booking", actor, price);
    return output;
}
