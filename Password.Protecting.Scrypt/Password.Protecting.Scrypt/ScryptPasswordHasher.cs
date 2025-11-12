using Scrypt;

namespace Password.Protecting.Scrypt
{
    public class ScryptPasswordHasher
    {
        private readonly string _pepper;
        private readonly ScryptEncoder _encoder;
       
        private const int ScryptN = 16384; 
        private const int ScryptR = 8;     
        private const int ScryptP = 1;     

        public ScryptPasswordHasher(string pepper)
            : this(pepper, ScryptN, ScryptR, ScryptP) 
        {
        }

        public ScryptPasswordHasher(string pepper, int n, int r, int p)
        {
            if (string.IsNullOrWhiteSpace(pepper))
            {
                throw new ArgumentException("O valor do pepper não pode ser nulo ou vazio.", nameof(pepper));
            }
            _pepper = pepper;

            _encoder = new ScryptEncoder(n, r, p);
        }

        public string Hash(string password)
        {           
            var passwordWithPepper = $"{password}{_pepper}";
            
            return _encoder.Encode(passwordWithPepper);
        }

        public bool VerifyHash(string password, string storedHash)
        {            
            var passwordWithPepper = $"{password}{_pepper}";
            
            return _encoder.Compare(passwordWithPepper, storedHash);
        }
    }
}