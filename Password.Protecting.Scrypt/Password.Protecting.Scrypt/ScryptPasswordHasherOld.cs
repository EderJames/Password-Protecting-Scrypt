using Scrypt;

namespace Password.Protecting.Scrypt
{
    public class ScryptPasswordHasherOld
    {
        private readonly string _pepper;      

        public ScryptPasswordHasherOld(string pepper)
        {
            if (string.IsNullOrWhiteSpace(pepper))
            {
                throw new ArgumentException("O valor do pepper não pode ser nulo ou vazio.", nameof(pepper));
            }
            _pepper = pepper;
        }

        public string Hash(string password)
        {
            var passwordWithPepper = $"{password}{_pepper}";

            ScryptEncoder encoder = new();
            
            return encoder.Encode(passwordWithPepper);
        }

        public bool VerifyHash(string password, string storedHash)
        {
            var passwordWithPepper = $"{password}{_pepper}";

            ScryptEncoder encoder = new();

            return encoder.Compare(passwordWithPepper, storedHash);
        }
    }
}
