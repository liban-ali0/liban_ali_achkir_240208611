package tr.smartcity.banking;

/** An authenticated caller: the user's id and role (RESIDENT, MERCHANT or SAFETY_OFFICER). */
public record Session(long userId, String role) {
}
