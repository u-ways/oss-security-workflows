# Maps a security-severity score (a string such as "8.0", or a number) to a
# level with GitHub Code Scanning's thresholds: 9.0 or more CRITICAL, 7.0 or more
# HIGH, 4.0 or more MEDIUM, above 0 LOW. Anything else, including scores above
# 10.0 and non-numeric strings, is UNKNOWN.
def cvss_level:
  (if . == null then "" else tostring end) as $score
  | if ($score | test("^[0-9]+(\\.[0-9]+)?$")) then
      ($score | tonumber) as $n
      | if $n > 10 then "UNKNOWN"
        elif $n >= 9 then "CRITICAL"
        elif $n >= 7 then "HIGH"
        elif $n >= 4 then "MEDIUM"
        elif $n > 0 then "LOW"
        else "UNKNOWN"
        end
    else "UNKNOWN"
    end;

# True when the score is one Code Scanning reads (0.1 to 10.0).
def cvss_valid:
  (if . == null then "" else tostring end) | test("^[0-9]+(\\.[0-9]+)?$") and ((tonumber) > 0) and ((tonumber) <= 10);
